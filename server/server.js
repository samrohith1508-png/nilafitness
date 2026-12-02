/* Nila Fitness payment API (Razorpay Standard Checkout)
   POST /api/create-order   { amount (paise), receipt?, notes? } -> { order_id, amount, currency, key_id }
   POST /api/verify-payment { razorpay_order_id, razorpay_payment_id, razorpay_signature } -> { verified, ... }
   GET  /api/config         -> { key_id, test_mode }
   GET  /health             -> ok (the shop pings this so the free Render service wakes up early)
   Keys come only from environment variables: RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET. The secret never leaves this server. */
require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const Razorpay = require("razorpay");

const MIN_PAISE = 100;          // Razorpay's minimum: ₹1
const MAX_PAISE = 5000000;      // ₹50,000 cap so a broken cart can't create a huge order
const DEFAULT_ORIGINS = [
  "https://nilafitness.in", "https://www.nilafitness.in", "https://owner.nilafitness.in",
  "https://nilafitness.onrender.com", "https://nilafitness-owner.onrender.com",
  "http://localhost:8080", "http://127.0.0.1:8080"
];

function createApp({ client, keyId, keySecret, origins = DEFAULT_ORIGINS }) {
  const app = express();
  app.disable("x-powered-by");
  app.use(cors({ origin: (o, cb) => cb(null, !o || origins.includes(o)), methods: ["GET", "POST"] }));
  app.use(express.json({ limit: "20kb" }));

  app.get("/health", (req, res) => res.type("text").send("ok"));
  app.get("/api/config", (req, res) => res.json({ key_id: keyId, test_mode: keyId.startsWith("rzp_test_") }));

  app.post("/api/create-order", async (req, res) => {
    const amount = Number(req.body && req.body.amount);
    if (!Number.isInteger(amount) || amount < MIN_PAISE)
      return res.status(400).json({ error: `Amount must be a whole number of paise, at least ${MIN_PAISE} (₹1).` });
    if (amount > MAX_PAISE) return res.status(400).json({ error: "Amount is too large for online payment." });
    const receipt = String(req.body.receipt || "nila_" + Date.now()).replace(/[^\w\-]/g, "").slice(0, 40) || "nila_" + Date.now();
    const notes = {};
    for (const [k, v] of Object.entries(req.body.notes || {}).slice(0, 10)) notes[String(k).slice(0, 40)] = String(v).slice(0, 250);
    try {
      const order = await client.orders.create({ amount, currency: "INR", receipt, notes });
      res.json({ order_id: order.id, amount: order.amount, currency: order.currency, key_id: keyId });
    } catch (err) {
      const status = err && err.statusCode;
      console.error("create-order failed:", status, err && err.error ? JSON.stringify(err.error) : err);
      if (status === 401) return res.status(401).json({ error: "Payment server is not authorised with Razorpay. Check the API keys." });
      res.status(500).json({ error: "Could not start the payment. Please try again." });
    }
  });

  app.post("/api/verify-payment", async (req, res) => {
    const { razorpay_order_id: orderId, razorpay_payment_id: paymentId, razorpay_signature: signature } = req.body || {};
    if (![orderId, paymentId, signature].every(v => typeof v === "string" && v.length))
      return res.status(400).json({ verified: false, error: "razorpay_order_id, razorpay_payment_id and razorpay_signature are required." });
    const expected = crypto.createHmac("sha256", keySecret).update(orderId + "|" + paymentId).digest("hex");
    const a = Buffer.from(expected), b = Buffer.from(signature);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b))
      return res.status(400).json({ verified: false, error: "Payment signature did not match. The payment was not confirmed." });
    // Signature is genuine. Read back what was actually paid so the shop records Razorpay's amount, not the browser's.
    let payment = null;
    try { payment = await client.payments.fetch(paymentId); } catch (err) { console.error("payment fetch failed:", err && err.statusCode); }
    res.json({
      verified: true, order_id: orderId, payment_id: paymentId,
      amount: payment ? payment.amount : null, status: payment ? payment.status : null, method: payment ? payment.method : null
    });
  });

  app.use((err, req, res, next) => res.status(400).json({ error: "Bad request." }));
  return app;
}

module.exports = { createApp };

if (require.main === module) {
  const keyId = process.env.RAZORPAY_KEY_ID, keySecret = process.env.RAZORPAY_KEY_SECRET;
  if (!keyId || !keySecret) { console.error("Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET."); process.exit(1); }
  const origins = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(",").map(s => s.trim()).filter(Boolean) : DEFAULT_ORIGINS;
  const client = new Razorpay({ key_id: keyId, key_secret: keySecret });
  const port = process.env.PORT || 3000;
  createApp({ client, keyId, keySecret, origins }).listen(port, () => console.log("Nila pay API on port " + port + (keyId.startsWith("rzp_test_") ? " (TEST mode)" : "")));
}
