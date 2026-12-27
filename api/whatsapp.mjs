// Receives the owner's WhatsApp messages from Meta and passes them to the
// Claude task that answers them. It refuses everything until its settings exist.
//
// Vercel settings: META_APP_SECRET and CLAUDE_TASK_TOKEN.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

const PHONE_NUMBER_ID = '1536856232850434';
// SHA-256 of the owner's WhatsApp user ID. Messages from anyone else are dropped.
const OWNER_ID_HASH = '8c237a301bbfb3c6805866848e6da9c92fe43acd8c9d22e75509bba5ab0b1dcf';
const CLAUDE_TASK_ID = 'trig_014w6MyJM5irD9dmrPjiAFtu';
// Not a secret: it only confirms the address when it is registered with Meta.
// Every message is checked against Meta's signature instead.
const VERIFY_TOKEN = 'masterslinea-whatsapp';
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

function ownerMessages(payload) {
  const messages = [];
  for (const entry of payload?.entry ?? []) {
    for (const change of entry?.changes ?? []) {
      const value = change?.value;
      if (change?.field !== 'messages' || value?.metadata?.phone_number_id !== PHONE_NUMBER_ID) continue;
      for (const message of value.messages ?? []) {
        const sender = message.from_user_id;
        if (!sender || sha256(sender) !== OWNER_ID_HASH) continue;
        const text = message.text?.body ?? message.button?.text ?? message.reaction?.emoji;
        messages.push({
          messageId: message.id,
          inReplyTo: message.context?.id ?? message.reaction?.message_id ?? '',
          sentAt: message.timestamp ?? '',
          type: message.type,
          audioId: message.audio?.id ?? '',
          text: typeof text === 'string' ? text.slice(0, MAX_TEXT) : '',
        });
      }
    }
  }
  return messages;
}

// Meta calls this once, when the address is registered.
export async function GET(request) {
  const query = new URL(request.url).searchParams;
  const given = query.get('hub.verify_token') ?? '';
  if (query.get('hub.mode') !== 'subscribe' || !safeEqual(given, VERIFY_TOKEN)) {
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

  const messages = ownerMessages(payload);
  if (messages.length === 0) return new Response('OK');

  const { CLAUDE_TASK_TOKEN } = process.env;
  if (!CLAUDE_TASK_TOKEN) return new Response('Not configured', { status: 503 });

  // Anything but 200 makes Meta try again later, so a message is not lost.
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
        body: JSON.stringify({ text: JSON.stringify({ whatsappMessages: messages }) }),
      },
    );
    return started.ok ? new Response('OK') : new Response('Try again', { status: 502 });
  } catch {
    return new Response('Try again', { status: 502 });
  }
}
