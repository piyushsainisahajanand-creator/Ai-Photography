const express = require("express");

const { uploadImage } = require("../../middlewares/ailab/ailabUpload");
const controller = require("../../controllers/ailab/ailab.controller");

const router = express.Router();

router.post("/ai-photography", uploadImage(10), controller.aiPhotography);
router.post("/portrait-animation", uploadImage(5), controller.portraitAnimation);
router.post("/smart-skin", uploadImage(6), controller.smartSkin);

module.exports = router;
