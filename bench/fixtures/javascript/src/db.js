// Order lookups for the storefront API.
const mysql = require("mysql2");

const pool = mysql.createPool({ host: "localhost", user: "shop", database: "shop" });

function getOrder(req, res) {
  pool.query("SELECT * FROM orders WHERE id = " + req.params.id, (err, rows) => {
    res.json(rows);
  });
}

function getOrderSafe(req, res) {
  pool.query("SELECT * FROM orders WHERE id = ?", [req.params.id], (err, rows) => {
    res.json(rows);
  });
}

module.exports = { getOrder, getOrderSafe };
