const http = require("http");
const { exec } = require("child_process");

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    if (url.pathname !== "/greet") {
      res.end("ok");
      return;
    }
    const name = url.searchParams.get("name") || "world";
    // VULNERABLE: user input is interpolated into a shell command.
    exec(`echo hello ${name}`, (err, stdout) => res.end(stdout));
  })
  .listen(process.env.PORT || 3000, process.env.HOST || "127.0.0.1");
