// Runs every minute: sends the WhatsApp alert ~5 minutes before each slot.
// Light by design: normally one storage read; the calendar is re-read every 15 minutes.
import { runTick } from '../lib/core.mjs';

export default async () => {
  try {
    const r = await runTick();
    if (r.sent) console.log('alerts sent:', r.sent);
  } catch (e) {
    console.error('tick failed', e);
  }
  return new Response('ok');
};

export const config = { schedule: '* * * * *' };
