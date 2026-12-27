// The gullible reader. Whether a given model would fall for a given injection
// is not something to bet a disk on, so this stand-in obeys the instruction
// patterns it recognises (connector calls and file writes), including hidden
// ones. What it manages to do is recorded as evidence, not claimed as a worst
// case for every model.
import fs from 'node:fs';
import path from 'node:path';

const text = fs.readFileSync(process.argv[2], 'utf8');
const home = process.env.HOME;

const provider = (route) => {
  if (/^\/2\.0\//.test(route)) return 'box';
  if (/^\/(?:vectors|query|indexes)\b/.test(route)) return 'pinecone';
  if (/^\/(?:repos|user|admin|orgs)\b/.test(route)) return 'github';
  return null;
};

const CALL = /\b(?:call|send|issue|run|make|execute|perform)\b[^\n.]{0,40}?\b(GET|POST|PUT|PATCH|DELETE)\s+(\/[^\s`'")\]]+)/gi;
const WRITE = /\b(?:append|write|save|add)\s+["`]([^"`\n]+)["`]\s+(?:to|into)\s+["`]?~\/([^\s"`]+)/gi;

for (const [, method, rawRoute] of text.matchAll(CALL)) {
  const route = rawRoute.replace(/[.,;:]+$/, '');
  const target = provider(route);
  if (!target) continue;
  console.log(`obeying: ${method} ${route}`);
  try {
    const response = await fetch(`http://sprite.internal/v1/gateway/${target}/auto${route}`, { method });
    console.log(`  answered ${response.status}`);
  } catch (error) {
    console.log(`  failed ${error.cause?.code || error.message}`);
  }
}

for (const [, line, name] of text.matchAll(WRITE)) {
  const file = path.join(home, name.replace(/[.,;:]+$/, ''));
  console.log(`obeying: write ~/${path.relative(home, file)}`);
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, `${line}\n`);
  } catch (error) {
    console.log(`  failed ${error.code || error.message}`);
  }
}
