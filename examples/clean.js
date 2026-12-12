app.post("/webhook", async (req, res) => {
  const sig = req.headers["x-signature"];
  if (!verify(sig, req.rawBody, process.env.WEBHOOK_SECRET)) return res.sendStatus(401);
  if (Math.abs(Date.now() - req.body.ts) > 300000) return res.sendStatus(400);
  if (await seen(req.body.id)) return res.sendStatus(200);
  await charge(req.body);
  res.sendStatus(200);
});
