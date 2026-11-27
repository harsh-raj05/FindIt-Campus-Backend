
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const ImageKit = require("@imagekit/nodejs");

const app = express();

app.use(cors());
app.use(express.json());

const imagekit = new ImageKit({
  privateKey: process.env.IMAGEKIT_PRIVATE_KEY
});

app.get("/", (req, res) => {
  res.send("FindIt Campus Backend is running!");
});

app.get("/api/imagekit/auth", (req, res) => {
  const auth = imagekit.helper.getAuthenticationParameters();

  res.json({
    ...auth,
    publicKey: process.env.IMAGEKIT_PUBLIC_KEY
  });
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server running on port ${PORT}`);
});
