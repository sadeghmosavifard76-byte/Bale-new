const http = require('http');
const config = require('./config');
const bale = require('./bale');
const { generate } = require('./gemini');

const chats = new Map(); // chatId -> { history, times }
const FALLBACK = 'پیام شما رسید. همکار ما به‌زودی پاسخ می‌دهد.';
const log = e => console.error(config.redact(e.message || e));

function chatState(id) {
  const state = chats.get(id) || { history: [], times: [] };
  chats.delete(id);
  chats.set(id, state);
  if (chats.size > config.maxChats) chats.delete(chats.keys().next().value);
  return state;
}

async function handle(message) {
  if (!message?.text || message.chat.type !== 'private') return;
  const id = message.chat.id;
  const state = chatState(id);
  const now = Date.now();
  state.times = state.times.filter(t => now - t < 60000);
  if (state.times.length >= config.maxPerMinute) return;
  state.times.push(now);

  if (message.text.length > config.maxInput) {
    return bale.sendMessage(id, 'پیام خیلی طولانی است. لطفاً کوتاه‌تر بنویسید.');
  }
  const turns = [...state.history, { role: 'user', parts: [{ text: message.text }] }];
  let reply = FALLBACK;
  try {
    reply = await generate(turns);
    state.history = [...turns, { role: 'model', parts: [{ text: reply }] }].slice(-config.historyTurns);
  } catch (e) { log(e); }
  await bale.sendMessage(id, reply);
}

async function main() {
  http.createServer((req, res) => res.end('ok')).listen(config.port);
  if (!config.token || !config.geminiKey) return log('BALE_TOKEN or GEMINI_API_KEY is missing');
  console.log('bot started');
  let offset = 0;
  for (;;) {
    try {
      const updates = await bale.getUpdates(offset);
      for (const u of updates) {
        offset = u.update_id + 1;
        await handle(u.message).catch(log);
      }
    } catch (e) {
      log(e);
      await new Promise(r => setTimeout(r, 5000));
    }
  }
}

if (require.main === module) main();
module.exports = { handle };
