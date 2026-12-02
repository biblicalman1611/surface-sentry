import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(path.join(here, '..', 'package.json'), 'utf8'));

export const NAME = pkg.name;
export const VERSION = pkg.version;
export const INFORMATION_URI = 'https://github.com/biblicalman1611/surface-sentry';
export const USER_AGENT = `${NAME}/${VERSION} (+${INFORMATION_URI})`;
