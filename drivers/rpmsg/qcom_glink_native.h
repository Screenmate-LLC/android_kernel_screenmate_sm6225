/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2016-2017, Linaro Ltd
 */

#ifndef __QCOM_GLINK_NATIVE_H__
#define __QCOM_GLINK_NATIVE_H__

#define GLINK_FEATURE_INTENT_REUSE	BIT(0)
#define GLINK_FEATURE_MIGRATION		BIT(1)
#define GLINK_FEATURE_TRACER_PKT	BIT(2)
#define GLINK_FEATURE_ZERO_COPY		BIT(3)
#define GLINK_FEATURE_ZERO_COPY_POOLS	BIT(4)
#define GLINK_FEATURE_SHORT_CMD         BIT(8)

struct qcom_glink_pipe {
	size_t length;

	size_t (*avail)(struct qcom_glink_pipe *glink_pipe);

	void (*peak)(struct qcom_glink_pipe *glink_pipe, void *data,
		     unsigned int offset, size_t count);
	void (*advance)(struct qcom_glink_pipe *glink_pipe, size_t count);

	void (*write)(struct qcom_glink_pipe *glink_pipe,
		      const void *hdr, size_t hlen,
		      const void *data, size_t dlen);

	void (*reset)(struct qcom_glink_pipe *glink_pipe);
};

struct qcom_glink;
extern const struct dev_pm_ops glink_native_pm_ops;

/*
 * RPM cold boots on deep sleep exit and on hibernation restore, so its
 * edge has to be brought up again ("quickboot") under the live rpm-smd.
 */
#define GLINK_RPM_QUICKBOOT \
	(IS_ENABLED(CONFIG_RPMSG_QCOM_GLINK_RPM) && \
	 (IS_ENABLED(CONFIG_DEEPSLEEP) || IS_ENABLED(CONFIG_HIBERNATION)))

#if GLINK_RPM_QUICKBOOT
void glink_rpm_ready_wait(void);
void glink_rpm_quickboot_prepare(void);
#endif

struct qcom_glink *qcom_glink_native_probe(struct device *dev,
					   unsigned long features,
					   struct qcom_glink_pipe *rx,
					   struct qcom_glink_pipe *tx,
					   bool intentless);
int qcom_glink_native_start(struct qcom_glink *glink);
void qcom_glink_native_remove(struct qcom_glink *glink);

void qcom_glink_native_unregister(struct qcom_glink *glink);

void *qcom_glink_prepare_da_for_cpu(u64 da, size_t len);

#endif
