const usageService = require("../../services/hairstyle-api/usage.service");

exports.checkFreeLimit = async (req, res) => {
    try {
        const deviceId = req.body?.device_id?.trim();

        if (!deviceId) {
            return res.status(400).json({
                success: false,
                message: "device_id is required"
            });
        }

        const { free_limit, used, remaining, expired } =
            await usageService.getUsageStats(deviceId);

        return res.status(200).json({
            success: true,
            data: {
                device_id: deviceId,
                free_limit,
                used,
                remaining,
                expired,
                message: expired
                    ? "Your free generation limit has expired. Please upgrade to Premium."
                    : `You have ${remaining} free generation${remaining === 1 ? "" : "s"} remaining.`
            }
        });

    } catch (error) {
        console.error(error);

        return res.status(500).json({
            success: false,
            message: error.message
        });
    }
};
