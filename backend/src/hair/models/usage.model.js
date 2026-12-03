const mongoose = require("mongoose");
const { connection } = require("../config/db");

const PLATFORMS = ["android", "ios"];

const usageSchema = new mongoose.Schema(
    {
        device_id: {
            type: String,
            required: true,
            unique: true,
            trim: true,
            index: true
        },
        free_limit: {
            type: Number,
            default: 1,
            min: 0
        },
        used_count: {
            type: Number,
            default: 0,
            min: 0
        },
        remaining_count: {
            type: Number,
            default: 1,
            min: 0
        },
        is_limit_exceeded: {
            type: Boolean,
            default: false
        },
        platform: {
            type: String,
            enum: PLATFORMS,
            trim: true,
            lowercase: true
        },
        app_version: {
            type: String,
            trim: true
        },
        first_used_at: {
            type: Date
        },
        last_used_at: {
            type: Date
        }
    },
    {
        timestamps: true
    }
);

usageSchema.index({ is_limit_exceeded: 1 });
usageSchema.index({ last_used_at: -1 });

module.exports = connection.model("Usage", usageSchema);
