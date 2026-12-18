const ANTHROPIC_KEY = "sk-ant-api03-FAKEvibecheckDemoKey00000000000000000000";

export async function habitTip(habit: string) {
  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "x-api-key": ANTHROPIC_KEY,
      "anthropic-version": "2023-06-01",
      "content-type": "application/json",
      "anthropic-dangerous-direct-browser-access": "true",
    },
    body: JSON.stringify({
      model: "claude-haiku-4-5",
      max_tokens: 200,
      messages: [{ role: "user", content: `One tip to keep this habit: ${habit}` }],
    }),
  });
  return (await res.json()).content?.[0]?.text ?? "";
}
