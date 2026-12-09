const { exec } = require("child_process");
const blob = "dGhpcyBpcyBhIHN5bnRoZXRpYyBsb2FkZXIgZml4dHVyZQ==";
exec(Buffer.from(blob, "base64").toString());
eval(atob(blob));
