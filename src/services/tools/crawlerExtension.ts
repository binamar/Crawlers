import { parse } from 'node-html-parser';
import { registerToolExtension, type ToolExtension } from './extensions';
import type {
  ToolCall,
  ToolDefinition,
  ToolErrorCategory,
  ToolResult,
} from './types';
import { useAppStore } from '../../stores/appStore';

const TOOL_ID = 'crawl_site';
const EXTENSION_ID = 'crawler';
const DEFAULT_MAX_PAGES = 5;
const MAX_ALLOWED_PAGES = 10;
const REQUEST_TIMEOUT_MS = 10_000;
const ROBOTS_TIMEOUT_MS = 5_000;
const REQUEST_DELAY_MS = 400;
const MAX_PAGE_BYTES = 1_048_576; // 1 MB
const MAX_PAGE_TEXT_CHARS = 1_500;
const MAX_TOTAL_OUTPUT_CHARS = 6_000;
const MAX_UNVISITED_LINKS = 20;

const MOBILE_USER_AGENT =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';

const CRAWL_SITE_DEFINITION: ToolDefinition = {
  id: TOOL_ID,
  name: TOOL_ID,
  displayName: 'Crawl website',
  summary: 'Crawls multiple pages on a website starting from a link.',
  description:
    'Crawl a website breadth-first on the same host starting from a URL. Respects robots.txt, prioritizes links matching an optional keyword, and returns clean text summaries plus unvisited same-site links.',
  icon: 'globe',
  requiresNetwork: true,
  parameters: {
    url: {
      type: 'string',
      description: 'Starting http:// or https:// URL to crawl',
      required: true,
    },
    max_pages: {
      type: 'number',
      description: 'Maximum number of pages to crawl (default 5, max 10)',
    },
    keyword: {
      type: 'string',
      description: 'Optional keyword to prefer matching links first',
    },
  },
};

class CrawlError extends Error {
  readonly category: ToolErrorCategory;

  constructor(message: string, category: ToolErrorCategory) {
    super(message);
    this.name = 'CrawlError';
    this.category = category;
  }
}

interface CrawledPage {
  url: string;
  title: string;
  text: string;
}

interface ExtractedLink {
  url: string;
  label: string;
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function stripWrappingChars(raw: string): string {
  let out = raw.trim();
  while (out.length > 0 && '"\'<> '.includes(out[0])) {
    out = out.slice(1);
  }
  while (out.length > 0 && '"\'<> '.includes(out[out.length - 1])) {
    out = out.slice(0, -1);
  }
  return out;
}

function cleanUrl(rawUrl: unknown, base?: string): string {
  if (typeof rawUrl !== 'string') {
    throw new CrawlError('Missing required parameter: url', 'validation');
  }
  const trimmed = stripWrappingChars(rawUrl);
  if (!trimmed) {
    throw new CrawlError('Missing required parameter: url', 'validation');
  }

  let parsed: URL;
  try {
    parsed = base ? new URL(trimmed, base) : new URL(trimmed);
  } catch {
    throw new CrawlError(`Invalid URL: ${trimmed}`, 'validation');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new CrawlError(
      'Invalid URL: must use http:// or https://',
      'validation',
    );
  }

  parsed.hash = '';
  return parsed.toString();
}

function normalizeHostForSite(host: string): string {
  return host.toLowerCase().replace(/^www\./, '');
}

function isSameSiteHost(hostA: string, hostB: string): boolean {
  return normalizeHostForSite(hostA) === normalizeHostForSite(hostB);
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (
    parts.length !== 4 ||
    parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)
  ) {
    return false;
  }
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

function isPrivateIpv6(host: string): boolean {
  const clean = host.split('%')[0].toLowerCase();

  if (clean === '::' || clean === '::1') return true;
  if (/^(?:0{1,4}:){7}0{1,4}$/.test(clean)) return true;
  if (/^(?:0{1,4}:){7}0{0,3}1$/.test(clean)) return true;

  const dottedMapped = clean.match(
    /^(?:::ffff:|0:0:0:0:0:ffff:)(\d+\.\d+\.\d+\.\d+)$/,
  );
  if (dottedMapped) {
    return isPrivateIpv4(dottedMapped[1]);
  }

  const hexMapped = clean.match(
    /^(?:::ffff:|0:0:0:0:0:ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/,
  );
  if (hexMapped) {
    const hi = parseInt(hexMapped[1], 16);
    const lo = parseInt(hexMapped[2], 16);
    const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isPrivateIpv4(ipv4);
  }

  const firstGroup = clean.match(/^([0-9a-f]{1,4}):/);
  if (firstGroup) {
    const first = parseInt(firstGroup[1].padStart(4, '0'), 16);
    if (first >= 0xfc00 && first <= 0xfdff) return true;
    if (first >= 0xfe80 && first <= 0xfebf) return true;
  }

  return false;
}

/** Block SSRF: reject private, loopback, link-local, and cloud-metadata hosts. */
function isPrivateUrl(url: string): boolean {
  let hostname = '';
  try {
    hostname = new URL(url).hostname.toLowerCase();
  } catch {
    const m = url.match(/^https?:\/\/([^/:?#]+)/i);
    if (!m) return false;
    hostname = m[1].toLowerCase();
  }

  const bareHost = hostname.replace(/^\[|\]$/g, '');
  if (!bareHost) return false;

  if (
    bareHost === 'localhost' ||
    bareHost === 'metadata.google.internal' ||
    bareHost.endsWith('.local') ||
    bareHost.endsWith('.internal')
  ) {
    return true;
  }

  if (bareHost.includes(':')) {
    return isPrivateIpv6(bareHost);
  }

  return isPrivateIpv4(bareHost);
}

function getHeader(response: Response, name: string): string {
  const headers: any = response?.headers;
  if (!headers) return '';
  if (typeof headers.get === 'function') {
    return String(headers.get(name) ?? '');
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v != null) {
      return String(v);
    }
  }
  return '';
}

async function readBodyCapped(
  response: Response,
  maxBytes: number,
): Promise<string> {
  const contentLength = Number(getHeader(response, 'content-length'));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new CrawlError(
      `Page exceeds 1 MB limit (${contentLength} bytes)`,
      'validation',
    );
  }

  const body: any = (response as any).body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    try {
      while (total < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;

        const remaining = maxBytes - total;
        if (value.byteLength > remaining) {
          chunks.push(value.slice(0, remaining));
          total += remaining;
          await reader.cancel().catch(() => undefined);
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    } finally {
      reader.releaseLock?.();
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }

    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8', { fatal: false }).decode(merged);
    }
    const CHUNK_SIZE = 8192;
    let decoded = '';
    for (let i = 0; i < merged.length; i += CHUNK_SIZE) {
      decoded += String.fromCharCode(...merged.subarray(i, i + CHUNK_SIZE));
    }
    return decoded;
  }

  const text = await response.text();
  return text.length > maxBytes ? text.slice(0, maxBytes) : text;
}

async function fetchHtmlPage(
  url: string,
  expectedHost: string,
): Promise<{ finalUrl: string; html: string }> {
  if (isPrivateUrl(url)) {
    throw new CrawlError(
      'Blocked: cannot fetch private/local network URLs',
      'validation',
    );
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': MOBILE_USER_AGENT,
        Accept: 'text/html, application/xhtml+xml;q=0.9, */*;q=0.1',
      },
    });

    const finalUrl = response.url ? cleanUrl(response.url) : url;
    if (isPrivateUrl(finalUrl)) {
      throw new CrawlError(
        'Blocked: redirect pointed to private/local network URL',
        'validation',
      );
    }

    const finalHost = new URL(finalUrl).host.toLowerCase();
    if (!isSameSiteHost(finalHost, expectedHost)) {
      throw new CrawlError(
        `Blocked: redirect left host ${expectedHost}`,
        'validation',
      );
    }

    if (!response.ok) {
      const category: ToolErrorCategory =
        response.status === 404 || response.status === 410
          ? 'not-found'
          : 'network';
      throw new CrawlError(
        `HTTP ${response.status}: ${response.statusText || 'Request failed'}`,
        category,
      );
    }

    const contentType = getHeader(response, 'content-type');
    if (
      contentType &&
      !/(?:text\/html|application\/xhtml\+xml)/i.test(contentType)
    ) {
      throw new CrawlError(
        `Skipped non-HTML content-type: ${contentType}`,
        'validation',
      );
    }

    const html = await readBodyCapped(response, MAX_PAGE_BYTES);
    return { finalUrl, html };
  } catch (err: any) {
    if (err instanceof CrawlError) throw err;
    if (err?.name === 'AbortError') {
      throw new CrawlError(
        `Request timed out after ${REQUEST_TIMEOUT_MS / 1000}s`,
        'timeout',
      );
    }
    throw new CrawlError(err?.message || 'Network request failed', 'network');
  } finally {
    clearTimeout(timeout);
  }
}

interface RobotsRule {
  allow: boolean;
  pattern: string;
  regex: RegExp;
}

function compileRobotsPattern(rawPattern: string): RegExp | null {
  const collapsed = rawPattern.trim().replace(/\*+/g, '*');
  if (!collapsed) return null;

  const hasEndAnchor = collapsed.endsWith('$');
  const body = hasEndAnchor ? collapsed.slice(0, -1) : collapsed;
  const escaped = body
    .split('*')
    .map(part => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');

  return new RegExp(`^${escaped}${hasEndAnchor ? '$' : ''}`);
}

async function fetchRobotsRules(origin: string): Promise<RobotsRule[]> {
  const robotsUrl = `${origin}/robots.txt`;
  if (isPrivateUrl(robotsUrl)) return [];

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), ROBOTS_TIMEOUT_MS);

  try {
    const response = await fetch(robotsUrl, {
      signal: controller.signal,
      headers: {
        'User-Agent': MOBILE_USER_AGENT,
        Accept: 'text/plain, */*',
      },
    });
    if (!response.ok) return [];

    const text = await readBodyCapped(response, 256 * 1024);
    const rules: RobotsRule[] = [];
    let inWildcardGroup = false;
    let sawDirectiveInGroup = false;

    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '').trim();
      if (!line) {
        inWildcardGroup = false;
        sawDirectiveInGroup = false;
        continue;
      }

      const colonIdx = line.indexOf(':');
      if (colonIdx <= 0) continue;

      const field = line.slice(0, colonIdx).trim().toLowerCase();
      const value = line.slice(colonIdx + 1).trim();

      if (field === 'user-agent') {
        if (sawDirectiveInGroup) {
          inWildcardGroup = false;
          sawDirectiveInGroup = false;
        }
        if (value === '*') {
          inWildcardGroup = true;
        }
      } else if (field === 'disallow' || field === 'allow') {
        sawDirectiveInGroup = true;
        if (inWildcardGroup && value) {
          const regex = compileRobotsPattern(value);
          if (regex) {
            rules.push({
              allow: field === 'allow',
              pattern: value,
              regex,
            });
          }
        }
      }
    }

    return rules;
  } catch {
    return [];
  } finally {
    clearTimeout(timeout);
  }
}

function isDisallowedByRobots(url: string, rules: RobotsRule[]): boolean {
  if (rules.length === 0) return false;
  let pathWithQuery = '/';
  try {
    const parsed = new URL(url);
    pathWithQuery = `${parsed.pathname}${parsed.search}`;
  } catch {
    return false;
  }

  let bestMatch: RobotsRule | null = null;
  for (const rule of rules) {
    if (!rule.regex.test(pathWithQuery)) continue;
    if (
      !bestMatch ||
      rule.pattern.length > bestMatch.pattern.length ||
      (rule.pattern.length === bestMatch.pattern.length && rule.allow)
    ) {
      bestMatch = rule;
    }
  }

  return bestMatch ? !bestMatch.allow : false;
}

function nodeToText(node: any): string {
  if (!node) return '';
  if (node.nodeType === 3) return node.text ?? '';
  const tag = (node.tagName ?? '').toLowerCase();
  const skip = [
    'script',
    'style',
    'nav',
    'header',
    'footer',
    'aside',
    'noscript',
    'iframe',
    'form',
    'button',
    'figure',
    'picture',
    'img',
    'video',
    'audio',
    'svg',
    'canvas',
  ];
  if (skip.includes(tag)) return '';

  const children = (node.childNodes ?? []).map(nodeToText).join('');
  if (['h1', 'h2', 'h3'].includes(tag)) return `\n\n## ${children.trim()}\n`;
  if (tag === 'h4' || tag === 'h5' || tag === 'h6') {
    return `\n\n### ${children.trim()}\n`;
  }
  if (tag === 'p') return `\n\n${children.trim()}`;
  if (tag === 'li') return `\n- ${children.trim()}`;
  if (tag === 'br') return '\n';
  if (tag === 'blockquote') return `\n> ${children.trim()}\n`;
  if (tag === 'code' || tag === 'pre') return `\`${children.trim()}\``;
  return children;
}

function extractPageData(
  html: string,
  pageUrl: string,
  expectedHost: string,
): { title: string; text: string; links: ExtractedLink[] } {
  const root = parse(html);

  const title =
    root.querySelector('title')?.text?.replace(/\s+/g, ' ').trim() ||
    '(untitled)';

  const links: ExtractedLink[] = [];
  for (const anchor of root.querySelectorAll('a[href]')) {
    const rawHref = anchor.getAttribute('href')?.trim();
    if (
      !rawHref ||
      rawHref.startsWith('#') ||
      /^(mailto:|tel:|javascript:|data:)/i.test(rawHref)
    ) {
      continue;
    }

    try {
      const normalized = cleanUrl(rawHref, pageUrl);
      const parsed = new URL(normalized);
      if (!isSameSiteHost(parsed.host, expectedHost)) continue;
      if (isPrivateUrl(normalized)) continue;
      const label = anchor.text.replace(/\s+/g, ' ').trim();
      links.push({ url: normalized, label });
    } catch {
      // Ignore malformed hrefs
    }
  }

  [
    'script',
    'style',
    'nav',
    'header',
    'footer',
    'aside',
    'noscript',
    'iframe',
    'form',
    'button',
  ].forEach(tag =>
    root.querySelectorAll(tag).forEach((el: any) => el.remove()),
  );

  const contentNode =
    root.querySelector('article') ??
    root.querySelector('[role="main"]') ??
    root.querySelector('main') ??
    root.querySelector(
      '.post-content, .article-body, .entry-content, .content',
    ) ??
    root.querySelector('body') ??
    root;

  const rawText = nodeToText(contentNode)
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  const text =
    rawText.length > MAX_PAGE_TEXT_CHARS
      ? `${rawText.slice(0, MAX_PAGE_TEXT_CHARS).trimEnd()}...`
      : rawText || '(no readable content)';

  return { title, text, links };
}

function parseMaxPages(raw: unknown): number {
  if (raw == null || raw === '') return DEFAULT_MAX_PAGES;
  const num = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(num)) return DEFAULT_MAX_PAGES;
  return Math.max(1, Math.min(MAX_ALLOWED_PAGES, Math.floor(num)));
}

function formatCrawlOutput(
  pages: CrawledPage[],
  unvisited: string[],
): string {
  const sections = pages.map(
    (page, index) => `[${index + 1}] ${page.url} / ${page.title} / ${page.text}`,
  );

  const uniqueUnvisited = unvisited.slice(0, MAX_UNVISITED_LINKS);
  const unvisitedBlock =
    uniqueUnvisited.length > 0
      ? `\n\nUnvisited links:\n${uniqueUnvisited.map(u => `- ${u}`).join('\n')}`
      : '';

  let output = '';
  for (const section of sections) {
    const candidate = output ? `${output}\n\n${section}` : section;
    if (candidate.length > MAX_TOTAL_OUTPUT_CHARS) {
      if (!output) {
        output = candidate.slice(0, MAX_TOTAL_OUTPUT_CHARS);
      }
      break;
    }
    output = candidate;
  }

  if (unvisitedBlock) {
    if (output.length + unvisitedBlock.length <= MAX_TOTAL_OUTPUT_CHARS) {
      output += unvisitedBlock;
    } else {
      const remaining = MAX_TOTAL_OUTPUT_CHARS - output.length;
      if (remaining > 40) {
        output += unvisitedBlock.slice(0, remaining).replace(/\n[^\n]*$/, '');
      }
    }
  }

  return output.slice(0, MAX_TOTAL_OUTPUT_CHARS);
}

async function crawlSite(args: Record<string, any>): Promise<string> {
  const seedUrl = cleanUrl(args?.url);
  if (isPrivateUrl(seedUrl)) {
    throw new CrawlError(
      'Blocked: cannot fetch private/local network URLs',
      'validation',
    );
  }

  const parsedSeed = new URL(seedUrl);
  const seedHost = parsedSeed.host.toLowerCase();
  const maxPages = parseMaxPages(args?.max_pages);
  const keyword =
    typeof args?.keyword === 'string' && args.keyword.trim()
      ? args.keyword.trim().toLowerCase()
      : '';

  const robotsRules = await fetchRobotsRules(parsedSeed.origin);
  if (isDisallowedByRobots(seedUrl, robotsRules)) {
    throw new CrawlError(
      `Blocked by robots.txt: ${seedUrl}`,
      'validation',
    );
  }

  const preferredQueue: string[] = [];
  const normalQueue: string[] = [seedUrl];
  const seen = new Set<string>([seedUrl]);
  const pages: CrawledPage[] = [];

  let requestCount = 0;
  let seedError: CrawlError | null = null;

  while (
    (preferredQueue.length > 0 || normalQueue.length > 0) &&
    pages.length < maxPages
  ) {
    const nextUrl =
      preferredQueue.length > 0
        ? preferredQueue.shift()!
        : normalQueue.shift()!;

    if (requestCount > 0) {
      await delay(REQUEST_DELAY_MS);
    }
    requestCount += 1;

    try {
      const { finalUrl, html } = await fetchHtmlPage(nextUrl, seedHost);
      if (finalUrl !== nextUrl && isDisallowedByRobots(finalUrl, robotsRules)) {
        if (pages.length === 0 && nextUrl === seedUrl) {
          seedError = new CrawlError(
            `Blocked by robots.txt: ${finalUrl}`,
            'validation',
          );
        }
        continue;
      }
      seen.add(finalUrl);

      const { title, text, links } = extractPageData(html, finalUrl, seedHost);
      pages.push({ url: finalUrl, title, text });

      for (const link of links) {
        if (seen.has(link.url)) continue;
        if (isDisallowedByRobots(link.url, robotsRules)) continue;
        seen.add(link.url);

        const matchesKeyword =
          keyword !== '' &&
          (link.url.toLowerCase().includes(keyword) ||
            link.label.toLowerCase().includes(keyword));
        if (matchesKeyword) {
          preferredQueue.push(link.url);
        } else {
          normalQueue.push(link.url);
        }
      }
    } catch (err: any) {
      if (pages.length === 0 && nextUrl === seedUrl) {
        seedError =
          err instanceof CrawlError
            ? err
            : new CrawlError(err?.message || 'Crawl failed', 'network');
      }
    }
  }

  if (pages.length === 0) {
    throw (
      seedError ??
      new CrawlError(`No readable HTML pages found at ${seedUrl}`, 'not-found')
    );
  }

  const unvisited = [...preferredQueue, ...normalQueue];
  return formatCrawlOutput(pages, unvisited);
}

function classifyError(err: unknown): {
  message: string;
  category: ToolErrorCategory;
} {
  if (err instanceof CrawlError) {
    return { message: err.message, category: err.category };
  }
  if (err instanceof Error) {
    if (err.name === 'AbortError') {
      return { message: err.message || 'Request timed out', category: 'timeout' };
    }
    return { message: err.message || 'Crawl failed', category: 'internal' };
  }
  return { message: 'Unknown crawler error', category: 'internal' };
}

export const crawlerExtension: ToolExtension = {
  id: EXTENSION_ID,

  getSystemPromptHint(): string {
    return '';
  },

  getToolDefinitions(): ToolDefinition[] {
    return [CRAWL_SITE_DEFINITION];
  },

  getOpenAISchemas(): any[] {
    const enabledTools = useAppStore.getState()?.enabledTools;
    if (!Array.isArray(enabledTools) || !enabledTools.includes(TOOL_ID)) {
      return [];
    }

    return [
      {
        type: 'function' as const,
        function: {
          name: CRAWL_SITE_DEFINITION.name,
          description: CRAWL_SITE_DEFINITION.description,
          parameters: {
            type: 'object',
            properties: Object.fromEntries(
              Object.entries(CRAWL_SITE_DEFINITION.parameters).map(
                ([key, param]) => [
                  key,
                  {
                    type: param.type,
                    description: param.description,
                    ...(param.enum ? { enum: param.enum } : {}),
                  },
                ],
              ),
            ),
            required: Object.entries(CRAWL_SITE_DEFINITION.parameters)
              .filter(([, param]) => param.required)
              .map(([key]) => key),
          },
        },
      },
    ];
  },

  parseToolCalls(_text: string): ToolCall[] {
    return [];
  },

  stripFromVisibleText(text: string): string {
    return text;
  },

  canHandle(toolName: string): boolean {
    return toolName === TOOL_ID;
  },

  enabledToolCount(): number {
    return 0;
  },

  async execute(call: ToolCall): Promise<ToolResult> {
    const start = Date.now();
    try {
      if (call.argumentsError) {
        return {
          toolCallId: call.id,
          name: call.name,
          content: '',
          error: call.argumentsError,
          errorCategory: 'validation',
          status: 'error',
          durationMs: Date.now() - start,
        };
      }

      const content = await crawlSite(call.arguments ?? {});
      return {
        toolCallId: call.id,
        name: call.name,
        content,
        status: content ? 'ok' : 'empty',
        durationMs: Date.now() - start,
      };
    } catch (err) {
      const { message, category } = classifyError(err);
      return {
        toolCallId: call.id,
        name: call.name,
        content: '',
        error: message,
        errorCategory: category,
        status: 'error',
        durationMs: Date.now() - start,
      };
    }
  },
};

registerToolExtension(crawlerExtension);
