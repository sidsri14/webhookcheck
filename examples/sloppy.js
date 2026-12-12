app.post("/webhook", async (req, res) => {
  await save(req.body);
  res.sendStatus(200);
});
// EXAMPLE ONLY - DO NOT USE
