// Image processing helpers.
const { exec, execFile } = require("child_process");

function makeThumbnail(req, res) {
  exec(`convert ${req.query.file} -resize 128x128 thumb.png`, (err) => {
    res.sendStatus(err ? 500 : 200);
  });
}

function makeThumbnailSafe(req, res) {
  execFile("convert", [req.query.file, "-resize", "128x128", "thumb.png"], (err) => {
    res.sendStatus(err ? 500 : 200);
  });
}

function calculate(req, res) {
  res.json({ result: eval(req.body.expression) });
}

module.exports = { makeThumbnail, makeThumbnailSafe, calculate };
