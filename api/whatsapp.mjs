// Receives WhatsApp replies from Meta and passes the owner's answers to the
// Claude task that handles them. It refuses everything until its settings exist.
//
// Vercel settings: WHATSAPP_VERIFY_TOKEN, META_APP_SECRET,
// CLAUDE_TASK_ID (trig_...), CLAUDE_TASK_TOKEN.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

const PHONE_NUMBER_ID = '1536856232850434';
// SHA-256 of the owner's WhatsApp user ID. Messages from anyone else are dropped.
const OWNER_ID_HASH = '8c237a301bbfb3c6805866848e6da9c92fe43acd8c9d22e75509bba5ab0b1dcf';
const MAX_TEXT = 4096;

const sha256 = (value) => createHash('sha256').update(value).digest('hex');

function safeEqual(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function validSignature(rawBody, header, secret) {
  if (!secret || !header) return false;
  const expected = 'sha256=' + createHmac('sha256', secret).update(rawBody).digest('hex');
  return safeEqual(header, expected);
}

function ownerAnswers(payload) {
  const answers = [];
  for (const entry of payload?.entry ?? []) {
    for (const change of entry?.changes ?? []) {
      const value = change?.value;
      if (change?.field !== 'messages' || value?.metadata?.phone_number_id !== PHONE_NUMBER_ID) continue;
      for (const message of value.messages ?? []) {
        const sender = message.from_user_id;
        if (!sender || sha256(sender) !== OWNER_ID_HASH) continue;
        const text = message.text?.body ?? message.button?.text;
        answers.push({
          messageId: message.id,
          inReplyTo: message.context?.id ?? '',
          sentAt: message.timestamp ?? '',
          type: message.type,
          text: typeof text === 'string' ? text.slice(0, MAX_TEXT) : '',
        });
      }
    }
  }
  return answers;
}

// Meta calls this once, when the address is registered.
export async function GET(request) {
  const query = new URL(request.url).searchParams;
  const expected = process.env.WHATSAPP_VERIFY_TOKEN;
  const given = query.get('hub.verify_token') ?? '';
  if (!expected || query.get('hub.mode') !== 'subscribe' || !safeEqual(given, expected)) {
    return new Response('Forbidden', { status: 403 });
  }
  return new Response(query.get('hub.challenge') ?? '', {
    status: 200,
    headers: { 'Content-Type': 'text/plain' },
  });
}

export async function POST(request) {
  const rawBody = Buffer.from(await request.arrayBuffer());
  if (!validSignature(rawBody, request.headers.get('x-hub-signature-256'), process.env.META_APP_SECRET)) {
    return new Response('Forbidden', { status: 403 });
  }

  let payload;
  try {
    payload = JSON.parse(rawBody.toString('utf8'));
  } catch {
    return new Response('Bad request', { status: 400 });
  }

  const answers = ownerAnswers(payload);
  if (answers.length === 0) return new Response('OK');

  const { CLAUDE_TASK_ID, CLAUDE_TASK_TOKEN } = process.env;
  if (!CLAUDE_TASK_ID || !CLAUDE_TASK_TOKEN) return new Response('Not configured', { status: 503 });

  // Anything but 200 makes Meta try again later, so an answer is not lost.
  try {
    const started = await fetch(
      `https://api.anthropic.com/v1/claude_code/routines/${CLAUDE_TASK_ID}/fire`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${CLAUDE_TASK_TOKEN}`,
          'anthropic-version': '2026-10-21',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ text: JSON.stringify({ whatsappAnswers: answers }) }),
      },
    );
    return started.ok ? new Response('OK') : new Response('Try again', { status: 502 });
  } catch {
    return new Response('Try again', { status: 502 });
  }
}
