const crypto = require("crypto");

function weakHash(buf) {
  return crypto.createHash("sha1").update(buf).digest("hex");
}

function encryptAead(key, iv) {
  return crypto.createCipheriv("aes-256-gcm", key, iv);
}
