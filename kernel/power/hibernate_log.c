/*
 * Copyright (c) 2026 Screenmate LLC-FZ
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/*
 * Saves the kernel log into the hibernation area of the logdump partition
 * once the image is written. The log buffer in the image ends at the
 * snapshot, so the messages of the image write are otherwise lost after the
 * restore, and all of them if the restore fails.
 *
 * Partition layout, shared with ABL (QcomModulePkg/Include/Library/LogDump.h)
 * and logdump_collector (vendor/screenmate/hardware/logdump): fixed areas of
 * a 4 KiB header block and a text payload. Writers clear the header, write
 * the payload and then the header, so a torn write leaves no valid header.
 * The collector saves NEW areas to /data and marks them COLLECTED.
 */

#define pr_fmt(fmt) "PM: hibernation log: " fmt

#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/crc32.h>
#include <linux/kmsg_dump.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/sizes.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>

#include "power.h"

#define LOG_PARTITION		"PARTLABEL=logdump"
#define LOG_AREA_OFFSET		0x120000
#define LOG_AREA_SIZE		SZ_1M
#define LOG_HEADER_BLOCK	SZ_4K
#define LOG_DATA_MAX		(LOG_AREA_SIZE - LOG_HEADER_BLOCK)

#define LOG_MAGIC		0x474c4d53 /* "SMLG" */
#define LOG_VERSION		1
#define LOG_TYPE_HIBERNATION	3
#define LOG_STATE_NEW		1
#define LOG_FLAG_TRUNCATED	BIT(0)

struct log_area_header {
	__le32 magic;
	__le16 version;
	__le16 header_size;
	__le32 type;
	__le32 state;
	__le32 seq;
	__le32 flags;
	__le32 data_len;
	__le32 data_crc;
	__le64 time_s;
	__le32 src_crc;
	u8 reserved[16];
	__le32 header_crc;
};
static_assert(sizeof(struct log_area_header) == 64);

/* CRC-32 as in zlib and UEFI CalculateCrc32() */
static u32 log_crc(const void *data, size_t len)
{
	return ~crc32_le(~0, data, len);
}

static bool log_header_valid(const struct log_area_header *hdr)
{
	return le32_to_cpu(hdr->magic) == LOG_MAGIC &&
	       le16_to_cpu(hdr->version) == LOG_VERSION &&
	       le16_to_cpu(hdr->header_size) == sizeof(*hdr) &&
	       le32_to_cpu(hdr->type) == LOG_TYPE_HIBERNATION &&
	       le32_to_cpu(hdr->header_crc) ==
			log_crc(hdr, offsetof(struct log_area_header,
					      header_crc));
}

/* @buf is vmalloc()ed, @len a multiple of PAGE_SIZE */
static int log_submit(struct block_device *bdev, unsigned int opf,
		      loff_t pos, void *buf, size_t len)
{
	struct bio *bio;
	size_t off;
	int ret;

	bio = bio_alloc(GFP_NOIO, len >> PAGE_SHIFT);
	bio_set_dev(bio, bdev);
	bio->bi_iter.bi_sector = pos >> SECTOR_SHIFT;
	bio->bi_opf = opf;

	for (off = 0; off < len; off += PAGE_SIZE) {
		if (bio_add_page(bio, vmalloc_to_page(buf + off), PAGE_SIZE,
				 0) != PAGE_SIZE) {
			bio_put(bio);
			return -EIO;
		}
	}

	ret = submit_bio_wait(bio);
	bio_put(bio);
	return ret;
}

static int log_write_area(struct block_device *bdev, void *area)
{
	struct log_area_header *hdr = area;
	struct kmsg_dump_iter iter;
	u32 seq = 1, flags = 0;
	size_t len;
	int ret;

	ret = log_submit(bdev, REQ_OP_READ, LOG_AREA_OFFSET, area,
			 LOG_HEADER_BLOCK);
	if (!ret && log_header_valid(hdr))
		seq = le32_to_cpu(hdr->seq) + 1;

	memset(area, 0, LOG_HEADER_BLOCK);
	ret = log_submit(bdev, REQ_OP_WRITE | REQ_SYNC | REQ_FUA,
			 LOG_AREA_OFFSET, area, LOG_HEADER_BLOCK);
	if (ret)
		return ret;

	kmsg_dump_rewind(&iter);
	kmsg_dump_get_buffer(&iter, true, area + LOG_HEADER_BLOCK,
			     LOG_DATA_MAX, &len);
	/* It starts past the oldest record when they don't all fit */
	if (iter.next_seq > iter.cur_seq)
		flags |= LOG_FLAG_TRUNCATED;

	if (len) {
		ret = log_submit(bdev, REQ_OP_WRITE | REQ_SYNC,
				 LOG_AREA_OFFSET + LOG_HEADER_BLOCK,
				 area + LOG_HEADER_BLOCK,
				 round_up(len, PAGE_SIZE));
		if (ret)
			return ret;
	}

	hdr->magic = cpu_to_le32(LOG_MAGIC);
	hdr->version = cpu_to_le16(LOG_VERSION);
	hdr->header_size = cpu_to_le16(sizeof(*hdr));
	hdr->type = cpu_to_le32(LOG_TYPE_HIBERNATION);
	hdr->state = cpu_to_le32(LOG_STATE_NEW);
	hdr->seq = cpu_to_le32(seq);
	hdr->flags = cpu_to_le32(flags);
	hdr->data_len = cpu_to_le32(len);
	hdr->data_crc = cpu_to_le32(log_crc(area + LOG_HEADER_BLOCK, len));
	hdr->time_s = cpu_to_le64(ktime_get_real_seconds());
	hdr->header_crc = cpu_to_le32(log_crc(hdr,
				offsetof(struct log_area_header, header_crc)));

	ret = log_submit(bdev, REQ_OP_WRITE | REQ_SYNC | REQ_PREFLUSH | REQ_FUA,
			 LOG_AREA_OFFSET, area, LOG_HEADER_BLOCK);
	if (!ret)
		pr_info("saved %zu bytes, seq %u\n", len, seq);
	return ret;
}

/*
 * Called with the image written and the devices still thawed for it, so the
 * block layer works as usual.
 */
void hibernate_log_save(void)
{
	const fmode_t mode = FMODE_READ | FMODE_WRITE;
	struct block_device *bdev;
	void *area;
	dev_t devt;
	int ret;

	devt = name_to_dev_t(LOG_PARTITION);
	if (!devt) {
		pr_warn("no %s\n", LOG_PARTITION);
		return;
	}

	bdev = blkdev_get_by_dev(devt, mode, NULL);
	if (IS_ERR(bdev)) {
		pr_err("failed to open %s: %ld\n", LOG_PARTITION,
		       PTR_ERR(bdev));
		return;
	}

	if (bdev_nr_sectors(bdev) <
	    (LOG_AREA_OFFSET + LOG_AREA_SIZE) >> SECTOR_SHIFT) {
		pr_err("%s is too small\n", LOG_PARTITION);
		goto put;
	}

	area = vzalloc(LOG_AREA_SIZE);
	if (!area)
		goto put;

	ret = log_write_area(bdev, area);
	if (ret)
		pr_err("failed to save: %d\n", ret);

	vfree(area);
put:
	blkdev_put(bdev, mode);
}
