const config = require('./config');

async function call(method, body) {
  const res = await fetch(`https://tapi.bale.ai/bot${config.token}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(60000),
  });
  const data = await res.json();
  if (!data.ok) throw new Error(`Bale ${method}: ${data.description}`);
  return data.result;
}

module.exports = {
  getUpdates: offset => call('getUpdates', { offset, timeout: 30 }),
  sendMessage: (chatId, text) => call('sendMessage', { chat_id: chatId, text: text.slice(0, 4000) }),
};
