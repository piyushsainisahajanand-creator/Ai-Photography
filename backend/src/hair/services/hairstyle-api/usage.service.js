const Usage = require("../../models/usage.model");

const FREE_LIMIT = 1;

function extractDeviceMetadata(body = {}) {
    const platform = body.platform?.trim()?.toLowerCase();
    const appVersion = body.app_version?.trim();

    return {
        platform: ["android", "ios"].includes(platform) ? platform : undefined,
        app_version: appVersion || undefined
    };
}

/**
 * Checks whether the given device_id is still within its free limit.
 * Throws if the free limit is reached.
 * device_id is optional: without it there is nothing to track, so no limit is applied.
 * Does NOT increment the count (increment happens only after success).
 */
async function assertUsageAllowed(deviceId) {
    if (!deviceId) {
        return;
    }

    const usage = await Usage.findOne({ device_id: deviceId })
        .select("used_count free_limit")
        .lean();

    const count = usage?.used_count || 0;
    const freeLimit = usage?.free_limit ?? FREE_LIMIT;

    if (count >= freeLimit) {
        throw new Error(
            `Free generation limit reached (${freeLimit}). Upgrade to premium to continue.`
        );
    }
}

/**
 * Increments the usage count for a device_id after a successful
 * generation. Premium users are still tracked (for analytics) but
 * are never blocked by assertUsageAllowed.
 */
async function incrementUsage(deviceId, metadata = {}) {
    if (!deviceId) return;

    const now = new Date();

    const usage = await Usage.findOneAndUpdate(
        { device_id: deviceId },
        [
            {
                $set: {
                    device_id: deviceId,
                    free_limit: { $ifNull: ["$free_limit", FREE_LIMIT] },
                    used_count: {
                        $add: [{ $ifNull: ["$used_count", 0] }, 1]
                    },
                    first_used_at: { $ifNull: ["$first_used_at", now] },
                    last_used_at: now,
                    platform: metadata.platform
                        ? metadata.platform
                        : "$platform",
                    app_version: metadata.app_version
                        ? metadata.app_version
                        : "$app_version"
                }
            },
            {
                $set: {
                    remaining_count: {
                        $max: [
                            0,
                            {
                                $subtract: [
                                    "$free_limit",
                                    "$used_count"
                                ]
                            }
                        ]
                    },
                    is_limit_exceeded: {
                        $gte: ["$used_count", "$free_limit"]
                    }
                }
            }
        ],
        {
            upsert: true,
            returnDocument: "after",
            lean: true
        }
    );

    return usage;
}

async function getUsageStats(deviceId) {
    const usage = await Usage.findOne({ device_id: deviceId })
        .select("used_count free_limit remaining_count is_limit_exceeded")
        .lean();

    const freeLimit = usage?.free_limit ?? FREE_LIMIT;
    const used = usage?.used_count || 0;
    const remaining = usage?.remaining_count ?? Math.max(freeLimit - used, 0);
    const expired = usage?.is_limit_exceeded ?? used >= freeLimit;

    return {
        free_limit: freeLimit,
        used,
        remaining,
        expired
    };
}

module.exports = {
    FREE_LIMIT,
    extractDeviceMetadata,
    assertUsageAllowed,
    incrementUsage,
    getUsageStats
};
