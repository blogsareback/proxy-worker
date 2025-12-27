import { parseHTML } from "linkedom/worker";
import { Readability } from "@mozilla/readability";
import { XMLParser } from "fast-xml-parser";

// =============================================================================
// Types
// =============================================================================

interface Env {
  BAB_API_KEY?: string;
  ALLOWED_ORIGINS?: string;
  MAX_RESPONSE_SIZE_MB?: string;
  MAX_HTML_SIZE_MB?: string;
  DEFAULT_TIMEOUT_MS?: string;
  MAX_TIMEOUT_MS?: string;
}

interface FetchRequest {
  url: string;
  headers?: Record<string, string>;
  timeout?: number;
}

interface ParseRequest {
  url: string;
  format?: "html" | "text" | "both";
  timeout?: number;
}

interface DiscoverRequest {
  url: string;
  timeout?: number;
}

interface DiscoveredFeed {
  url: string;
  title: string | null;
  type: "rss" | "atom" | "unknown";
}

interface FeedMetadata {
  title: string | null;
  description: string | null;
  link: string | null;
  language: string | null;
  last_build_date: string | null;
}

interface FeedItem {
  title: string | null;
  link: string | null;
  pub_date: string | null;
  content: string | null;
  description: string | null;
}

interface ContentAnalysis {
  has_full_content: boolean;
  average_content_length: number;
  sample_size: number;
}

interface DiscoverImages {
  site_icon: string | null;
  og_image: string | null;
}

interface PlatformSuggestion {
  platform: string;
  url: string;
  label: string;
}

type InputType = "homepage" | "article" | "feed" | "username";

type ErrorCode =
  | "INVALID_URL"
  | "BLOCKED_URL"
  | "FETCH_FAILED"
  | "TIMEOUT"
  | "CONTENT_TOO_LARGE"
  | "PARSE_FAILED"
  | "DISCOVERY_FAILED"
  | "UNSUPPORTED";

// =============================================================================
// HTML Sanitization Constants
// =============================================================================

/**
 * Tags allowed in sanitized HTML output
 */
const ALLOWED_TAGS = new Set([
  "h1", "h2", "h3", "h4", "h5", "h6",
  "p", "br",
  "ul", "ol", "li",
  "blockquote",
  "pre", "code",
  "em", "strong", "b", "i", "u", "s", "mark",
  "a", "img",
  "figure", "figcaption",
  "table", "thead", "tbody", "tr", "th", "td",
  "hr",
  "sup", "sub",
  "details", "summary",
  "div", "span", // Readability uses these as containers
]);

/**
 * Attributes allowed per tag - all other attributes are stripped
 */
const ALLOWED_ATTRS: Record<string, string[]> = {
  a: ["href"],
  img: ["src", "alt", "title"],
};

/**
 * Tags that should be completely removed (including their content)
 */
const DANGEROUS_TAGS = [
  "script", "style", "link", "meta",
  "iframe", "embed", "object",
  "form", "input", "button", "select", "textarea",
  "noscript", "template",
];

// =============================================================================
// Config
// =============================================================================

function getConfig(env: Env) {
  return {
    maxResponseSize: parseInt(env.MAX_RESPONSE_SIZE_MB || "10", 10) * 1024 * 1024,
    maxHtmlSize: parseInt(env.MAX_HTML_SIZE_MB || "10", 10) * 1024 * 1024,
    defaultTimeout: parseInt(env.DEFAULT_TIMEOUT_MS || "10000", 10),
    maxTimeout: parseInt(env.MAX_TIMEOUT_MS || "30000", 10),
  };
}

// =============================================================================
// CORS
// =============================================================================

function corsHeaders(env: Env): Record<string, string> {
  const origin = env.ALLOWED_ORIGINS || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-API-Key",
    "Access-Control-Max-Age": "86400",
  };
}

function corsResponse(env: Env): Response {
  return new Response(null, {
    status: 204,
    headers: corsHeaders(env),
  });
}

function jsonResponse(
  data: unknown,
  env: Env,
  status = 200
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(env),
    },
  });
}

// =============================================================================
// Auth
// =============================================================================

function validateApiKey(request: Request, env: Env): boolean {
  if (!env.BAB_API_KEY) return true; // No key configured = public access
  const provided = request.headers.get("X-API-Key");
  if (!provided) return false;

  // Constant-time comparison to prevent timing attacks
  if (provided.length !== env.BAB_API_KEY.length) return false;
  let result = 0;
  for (let i = 0; i < provided.length; i++) {
    result |= provided.charCodeAt(i) ^ env.BAB_API_KEY.charCodeAt(i);
  }
  return result === 0;
}

// =============================================================================
// SSRF Protection
// =============================================================================

const PRIVATE_IP_RANGES = [
  // IPv4 private ranges
  /^10\./,
  /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
  /^192\.168\./,
  /^127\./,
  /^169\.254\./,
  /^0\./,
  // IPv4-mapped IPv6
  /^::ffff:10\./,
  /^::ffff:172\.(1[6-9]|2[0-9]|3[0-1])\./,
  /^::ffff:192\.168\./,
  /^::ffff:127\./,
];

const BLOCKED_HOSTNAMES = [
  "localhost",
  "metadata.google.internal",
  "169.254.169.254",
];

function isBlockedUrl(urlString: string): { blocked: boolean; reason?: string } {
  let url: URL;
  try {
    url = new URL(urlString);
  } catch {
    return { blocked: true, reason: "Invalid URL format" };
  }

  // Only allow http/https
  if (!["http:", "https:"].includes(url.protocol)) {
    return { blocked: true, reason: "Only HTTP/HTTPS protocols allowed" };
  }

  const hostname = url.hostname.toLowerCase();

  // Check blocked hostnames
  if (BLOCKED_HOSTNAMES.includes(hostname)) {
    return { blocked: true, reason: "Blocked hostname" };
  }

  // Check .local domains
  if (hostname.endsWith(".local")) {
    return { blocked: true, reason: "Local domains not allowed" };
  }

  // Check private IP ranges
  for (const range of PRIVATE_IP_RANGES) {
    if (range.test(hostname)) {
      return { blocked: true, reason: "Private IP addresses not allowed" };
    }
  }

  // Check IPv6 loopback and private
  if (hostname === "::1" || hostname.startsWith("fc") || hostname.startsWith("fd") || hostname.startsWith("fe80")) {
    return { blocked: true, reason: "Private IPv6 addresses not allowed" };
  }

  return { blocked: false };
}

// =============================================================================
// Error Helpers
// =============================================================================

function errorResponse(
  code: ErrorCode,
  message: string,
  env: Env,
  status?: number | null
): Response {
  return jsonResponse(
    {
      success: false,
      error: { code, message, status: status ?? null },
    },
    env
  );
}

// =============================================================================
// HTML Sanitization
// =============================================================================

/**
 * Sanitize HTML from Readability output.
 * - Removes dangerous tags completely
 * - Strips attributes not in the allowlist
 * - Validates href to prevent javascript: and data: URLs
 * - Resolves relative image URLs to absolute using the base URL
 */
function sanitizeHtml(html: string, baseUrl: string): string {
  // Wrap in a container to ensure we have a proper body element
  // (Readability outputs fragments, not full documents)
  const { document } = parseHTML(`<!DOCTYPE html><html><body>${html}</body></html>`);

  const body = document.body;
  if (!body) {
    return "";
  }

  // Remove dangerous tags completely (including their content)
  for (const tagName of DANGEROUS_TAGS) {
    const elements = body.querySelectorAll(tagName);
    for (const el of elements) {
      el.remove();
    }
  }

  // Process all remaining elements within body
  // We need to collect them first since we may modify the DOM
  const allElements = [...body.querySelectorAll("*")];

  for (const el of allElements) {
    const tagName = el.tagName.toLowerCase();

    // Remove unknown tags but preserve their content
    if (!ALLOWED_TAGS.has(tagName)) {
      // Replace element with its children
      const parent = el.parentNode;
      if (parent) {
        while (el.firstChild) {
          parent.insertBefore(el.firstChild, el);
        }
        parent.removeChild(el);
      }
      continue;
    }

    // Get allowed attributes for this tag (empty array if none specified)
    const allowedAttrs = ALLOWED_ATTRS[tagName] || [];

    // Remove all non-allowed attributes
    const attrs = [...el.attributes];
    for (const attr of attrs) {
      if (!allowedAttrs.includes(attr.name)) {
        el.removeAttribute(attr.name);
      }
    }

    // Validate href on anchor tags - block javascript: and data: URLs
    if (tagName === "a") {
      const href = el.getAttribute("href");
      if (href) {
        const hrefLower = href.toLowerCase().trim();
        if (hrefLower.startsWith("javascript:") || hrefLower.startsWith("data:")) {
          el.removeAttribute("href");
        }
      }
    }

    // Resolve relative image URLs to absolute
    if (tagName === "img") {
      const src = el.getAttribute("src");
      if (src && !src.startsWith("data:")) {
        try {
          // Check if it's already absolute
          if (!src.startsWith("http://") && !src.startsWith("https://")) {
            const absoluteUrl = new URL(src, baseUrl).href;
            el.setAttribute("src", absoluteUrl);
          }
        } catch {
          // Invalid URL - leave as-is
        }
      }
    }
  }

  return body.innerHTML;
}

// =============================================================================
// /health Handler
// =============================================================================

function handleHealth(env: Env): Response {
  return jsonResponse(
    {
      ok: true,
      version: "2.0.0",
      provider: "cloudflare-worker",
      capabilities: ["fetch", "parse", "discover"],
    },
    env
  );
}

// =============================================================================
// /fetch Handler
// =============================================================================

async function handleFetch(request: Request, env: Env): Promise<Response> {
  const config = getConfig(env);

  // Parse request body
  let body: FetchRequest;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON body" }, env, 400);
  }

  // Validate URL
  if (!body.url || typeof body.url !== "string") {
    return errorResponse("INVALID_URL", "URL is required", env);
  }

  // Check SSRF
  const ssrfCheck = isBlockedUrl(body.url);
  if (ssrfCheck.blocked) {
    return errorResponse("BLOCKED_URL", ssrfCheck.reason!, env);
  }

  // Calculate timeout
  const timeout = Math.min(
    body.timeout || config.defaultTimeout,
    config.maxTimeout
  );

  // Build headers to forward
  const forwardHeaders: Record<string, string> = {
    "User-Agent": "BlogsAreBack/1.0 (CORS Proxy)",
  };

  // Forward conditional GET headers
  if (body.headers) {
    const allowedHeaders = ["if-none-match", "if-modified-since"];
    for (const [key, value] of Object.entries(body.headers)) {
      if (allowedHeaders.includes(key.toLowerCase())) {
        forwardHeaders[key] = value;
      }
    }
  }

  // Fetch with timeout
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(body.url, {
      headers: forwardHeaders,
      signal: controller.signal,
      redirect: "follow",
    });

    clearTimeout(timeoutId);

    // Check content length before reading
    const contentLength = response.headers.get("content-length");
    if (contentLength && parseInt(contentLength, 10) > config.maxResponseSize) {
      return errorResponse(
        "CONTENT_TOO_LARGE",
        `Response exceeds ${config.maxResponseSize / 1024 / 1024}MB limit`,
        env
      );
    }

    // Extract relevant headers
    const responseHeaders: Record<string, string> = {};
    const headersToExtract = [
      "content-type",
      "etag",
      "last-modified",
      "cache-control",
      "content-length",
    ];
    for (const header of headersToExtract) {
      const value = response.headers.get(header);
      if (value) responseHeaders[header] = value;
    }

    // Handle 304 Not Modified
    if (response.status === 304) {
      return jsonResponse(
        {
          success: true,
          status: 304,
          headers: responseHeaders,
          body: null,
        },
        env
      );
    }

    // Read body with size limit
    const reader = response.body?.getReader();
    if (!reader) {
      return errorResponse("FETCH_FAILED", "No response body", env, response.status);
    }

    const chunks: Uint8Array[] = [];
    let totalSize = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      totalSize += value.length;
      if (totalSize > config.maxResponseSize) {
        reader.cancel();
        return errorResponse(
          "CONTENT_TOO_LARGE",
          `Response exceeds ${config.maxResponseSize / 1024 / 1024}MB limit`,
          env
        );
      }
      chunks.push(value);
    }

    // Combine chunks and decode
    const combined = new Uint8Array(totalSize);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.length;
    }
    const bodyText = new TextDecoder().decode(combined);

    return jsonResponse(
      {
        success: true,
        status: response.status,
        headers: responseHeaders,
        body: bodyText,
      },
      env
    );
  } catch (err) {
    clearTimeout(timeoutId);

    if (err instanceof Error) {
      if (err.name === "AbortError") {
        return errorResponse("TIMEOUT", `Request timed out after ${timeout}ms`, env);
      }
      return errorResponse("FETCH_FAILED", err.message, env);
    }
    return errorResponse("FETCH_FAILED", "Unknown error", env);
  }
}

// =============================================================================
// /parse Handler
// =============================================================================

async function handleParse(request: Request, env: Env): Promise<Response> {
  const config = getConfig(env);

  // Parse request body
  let body: ParseRequest;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON body" }, env, 400);
  }

  // Validate URL
  if (!body.url || typeof body.url !== "string") {
    return errorResponse("INVALID_URL", "URL is required", env);
  }

  // Check SSRF
  const ssrfCheck = isBlockedUrl(body.url);
  if (ssrfCheck.blocked) {
    return errorResponse("BLOCKED_URL", ssrfCheck.reason!, env);
  }

  const format = body.format || "both";
  const timeout = Math.min(
    body.timeout || 15000,
    config.maxTimeout
  );

  // Fetch the page
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(body.url, {
      headers: {
        "User-Agent": "BlogsAreBack/1.0 (CORS Proxy)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      },
      signal: controller.signal,
      redirect: "follow",
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      return errorResponse(
        "FETCH_FAILED",
        `HTTP ${response.status}: ${response.statusText}`,
        env,
        response.status
      );
    }

    // Check content length
    const contentLength = response.headers.get("content-length");
    if (contentLength && parseInt(contentLength, 10) > config.maxHtmlSize) {
      return errorResponse(
        "CONTENT_TOO_LARGE",
        `HTML exceeds ${config.maxHtmlSize / 1024 / 1024}MB limit`,
        env
      );
    }

    // Read HTML with size limit
    const reader = response.body?.getReader();
    if (!reader) {
      return errorResponse("FETCH_FAILED", "No response body", env);
    }

    const chunks: Uint8Array[] = [];
    let totalSize = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      totalSize += value.length;
      if (totalSize > config.maxHtmlSize) {
        reader.cancel();
        return errorResponse(
          "CONTENT_TOO_LARGE",
          `HTML exceeds ${config.maxHtmlSize / 1024 / 1024}MB limit`,
          env
        );
      }
      chunks.push(value);
    }

    const combined = new Uint8Array(totalSize);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.length;
    }
    const html = new TextDecoder().decode(combined);

    // Parse with linkedom
    const { document } = parseHTML(html);

    // Extract og:image before Readability modifies the document
    let image: string | null = null;
    const ogImage = document.querySelector('meta[property="og:image"]');
    if (ogImage) {
      image = ogImage.getAttribute("content");
    }
    if (!image) {
      const twitterImage = document.querySelector('meta[name="twitter:image"]');
      if (twitterImage) {
        image = twitterImage.getAttribute("content");
      }
    }

    // Run Readability
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const reader2 = new Readability(document as any);
    const article = reader2.parse();

    if (!article) {
      return errorResponse("PARSE_FAILED", "Could not extract article content", env);
    }

    // Resolve image URL to absolute
    if (image) {
      try {
        if (!image.startsWith("http://") && !image.startsWith("https://") && !image.startsWith("data:")) {
          image = new URL(image, body.url).href;
        }
      } catch {
        // Invalid URL - leave as-is
      }
    }

    // If no og:image, try to find first image in article
    if (!image && article.content) {
      const { document: contentDoc } = parseHTML(article.content);
      const firstImg = contentDoc.querySelector("img");
      if (firstImg) {
        const src = firstImg.getAttribute("src");
        if (src) {
          try {
            // Resolve to absolute URL
            image = new URL(src, body.url).href;
          } catch {
            image = src;
          }
        }
      }
    }

    // Sanitize HTML content (removes dangerous tags, strips attributes, resolves relative URLs)
    let sanitizedHtml: string | undefined;
    if (format === "html" || format === "both") {
      if (article.content) {
        sanitizedHtml = sanitizeHtml(article.content, body.url);
      }
    }

    // Build response based on format
    const result: Record<string, unknown> = {
      success: true,
      title: article.title,
      byline: article.byline || null,
      siteName: article.siteName || null,
      excerpt: article.excerpt || null,
      length: article.length,
      image,
    };

    if (format === "html" || format === "both") {
      result.htmlContent = sanitizedHtml;
    }
    if (format === "text" || format === "both") {
      result.textContent = article.textContent;
    }

    return jsonResponse(result, env);
  } catch (err) {
    clearTimeout(timeoutId);

    if (err instanceof Error) {
      if (err.name === "AbortError") {
        return errorResponse("TIMEOUT", `Request timed out after ${timeout}ms`, env);
      }
      return errorResponse("PARSE_FAILED", err.message, env);
    }
    return errorResponse("PARSE_FAILED", "Unknown error", env);
  }
}

// =============================================================================
// /discover Handler - Feed Discovery & Metadata Extraction
// =============================================================================

// Common feed paths to probe when no feeds found in HTML
const COMMON_FEED_PATHS = [
  "/feed",
  "/rss",
  "/atom.xml",
  "/feed.xml",
  "/rss.xml",
  "/index.xml",
  "/feeds/posts/default",
  "/blog/feed",
  "/feed/rss",
  "/feed/atom",
];

/**
 * Normalize a URL input - adds protocol if missing
 */
function normalizeUrl(input: string): string {
  let url = input.trim();

  // If no protocol, add https://
  if (!url.match(/^https?:\/\//i)) {
    url = `https://${url}`;
  }

  return url;
}

/**
 * Check if input looks like a username (no dots, no protocol)
 */
function isUsernameInput(input: string): boolean {
  const trimmed = input.trim();
  // Username pattern: alphanumeric, hyphens, underscores, optionally starting with @
  // No dots, no slashes, no protocol
  return /^@?[a-zA-Z0-9_-]+$/.test(trimmed) && !trimmed.includes(".");
}

/**
 * Detect the input type based on URL patterns
 */
function detectInputType(url: string): InputType {
  try {
    const parsed = new URL(url);
    const path = parsed.pathname.toLowerCase();

    // Check if it's a feed URL
    if (
      path.endsWith(".xml") ||
      path.endsWith(".rss") ||
      path.endsWith(".atom") ||
      path.includes("/feed") ||
      path.includes("/rss") ||
      path.includes("/atom")
    ) {
      return "feed";
    }

    // Check if it looks like an article URL
    // Common patterns: /YYYY/, /posts/, /blog/slug, /p/slug, /article/
    if (
      /\/\d{4}\//.test(path) ||
      /\/posts?\//.test(path) ||
      /\/articles?\//.test(path) ||
      /\/p\//.test(path) ||
      (path.split("/").filter(Boolean).length >= 2 && path !== "/")
    ) {
      return "article";
    }

    return "homepage";
  } catch {
    return "homepage";
  }
}

/**
 * Extract homepage URL from an article URL
 */
function extractHomepage(articleUrl: string): string {
  try {
    const parsed = new URL(articleUrl);
    // Try to find a sensible homepage
    const path = parsed.pathname;

    // Check for common blog path prefixes
    const blogPrefixes = ["/blog", "/posts", "/articles", "/news"];
    for (const prefix of blogPrefixes) {
      if (path.startsWith(prefix + "/") || path === prefix) {
        return `${parsed.origin}${prefix}`;
      }
    }

    // Default to origin
    return parsed.origin;
  } catch {
    return articleUrl;
  }
}

/**
 * Generate platform suggestions for a username
 */
function generatePlatformSuggestions(username: string): PlatformSuggestion[] {
  // Remove @ prefix if present
  const cleanUsername = username.replace(/^@/, "");

  return [
    {
      platform: "substack",
      url: `https://${cleanUsername}.substack.com`,
      label: "Substack",
    },
    {
      platform: "medium",
      url: `https://medium.com/@${cleanUsername}`,
      label: "Medium",
    },
    {
      platform: "ghost",
      url: `https://${cleanUsername}.ghost.io`,
      label: "Ghost",
    },
  ];
}

/**
 * Fetch URL with timeout and size limit
 */
async function fetchWithTimeout(
  url: string,
  timeout: number,
  maxSize: number
): Promise<{ ok: boolean; text?: string; status?: number; error?: string }> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      headers: {
        "User-Agent": "BlogsAreBack/1.0 (Feed Discovery)",
        "Accept": "text/html,application/xhtml+xml,application/xml,application/rss+xml,application/atom+xml,*/*;q=0.8",
      },
      signal: controller.signal,
      redirect: "follow",
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      return { ok: false, status: response.status, error: `HTTP ${response.status}` };
    }

    // Check content length
    const contentLength = response.headers.get("content-length");
    if (contentLength && parseInt(contentLength, 10) > maxSize) {
      return { ok: false, error: "Content too large" };
    }

    // Read with size limit
    const reader = response.body?.getReader();
    if (!reader) {
      return { ok: false, error: "No response body" };
    }

    const chunks: Uint8Array[] = [];
    let totalSize = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      totalSize += value.length;
      if (totalSize > maxSize) {
        reader.cancel();
        return { ok: false, error: "Content too large" };
      }
      chunks.push(value);
    }

    const combined = new Uint8Array(totalSize);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.length;
    }

    return { ok: true, text: new TextDecoder().decode(combined), status: response.status };
  } catch (err) {
    clearTimeout(timeoutId);
    if (err instanceof Error && err.name === "AbortError") {
      return { ok: false, error: "Timeout" };
    }
    return { ok: false, error: err instanceof Error ? err.message : "Unknown error" };
  }
}

/**
 * Extract feeds from HTML link tags
 */
function extractFeedsFromHtml(html: string, baseUrl: string): DiscoveredFeed[] {
  const { document } = parseHTML(`<!DOCTYPE html><html><head>${html}</head><body></body></html>`);
  const feeds: DiscoveredFeed[] = [];

  // Find all link elements with rel="alternate"
  const links = document.querySelectorAll('link[rel="alternate"]');

  for (const link of links) {
    const type = link.getAttribute("type")?.toLowerCase() || "";
    const href = link.getAttribute("href");
    const title = link.getAttribute("title");

    if (!href) continue;

    // Check if it's an RSS or Atom feed
    if (
      type.includes("rss") ||
      type.includes("atom") ||
      type.includes("xml")
    ) {
      let feedType: "rss" | "atom" | "unknown" = "unknown";
      if (type.includes("rss")) feedType = "rss";
      else if (type.includes("atom")) feedType = "atom";

      // Resolve relative URL
      let feedUrl = href;
      try {
        feedUrl = new URL(href, baseUrl).href;
      } catch {
        // Keep original if URL parsing fails
      }

      feeds.push({
        url: feedUrl,
        title: title || null,
        type: feedType,
      });
    }
  }

  return feeds;
}

/**
 * Extract images (favicon, og:image) from HTML
 */
function extractImagesFromHtml(html: string, baseUrl: string): DiscoverImages {
  const { document } = parseHTML(`<!DOCTYPE html><html><head>${html}</head><body></body></html>`);

  let siteIcon: string | null = null;
  let ogImage: string | null = null;

  // Find favicon
  const iconSelectors = [
    'link[rel="icon"]',
    'link[rel="shortcut icon"]',
    'link[rel="apple-touch-icon"]',
  ];

  for (const selector of iconSelectors) {
    const iconLink = document.querySelector(selector);
    if (iconLink) {
      const href = iconLink.getAttribute("href");
      if (href) {
        try {
          siteIcon = new URL(href, baseUrl).href;
          break;
        } catch {
          siteIcon = href;
          break;
        }
      }
    }
  }

  // Default favicon path
  if (!siteIcon) {
    try {
      siteIcon = new URL("/favicon.ico", baseUrl).href;
    } catch {
      // Ignore
    }
  }

  // Find og:image
  const ogImageMeta = document.querySelector('meta[property="og:image"]');
  if (ogImageMeta) {
    const content = ogImageMeta.getAttribute("content");
    if (content) {
      try {
        ogImage = new URL(content, baseUrl).href;
      } catch {
        ogImage = content;
      }
    }
  }

  return { site_icon: siteIcon, og_image: ogImage };
}

/**
 * Probe common feed paths in parallel
 */
async function probeCommonFeedPaths(
  baseUrl: string,
  timeout: number,
  maxSize: number
): Promise<DiscoveredFeed[]> {
  const origin = new URL(baseUrl).origin;
  const feeds: DiscoveredFeed[] = [];

  // Probe in batches of 3 to avoid overwhelming
  const batchSize = 3;
  for (let i = 0; i < COMMON_FEED_PATHS.length; i += batchSize) {
    const batch = COMMON_FEED_PATHS.slice(i, i + batchSize);
    const results = await Promise.all(
      batch.map(async (path) => {
        const feedUrl = `${origin}${path}`;
        const result = await fetchWithTimeout(feedUrl, timeout, maxSize);

        if (result.ok && result.text) {
          // Quick check if it looks like a feed
          const text = result.text.substring(0, 500).toLowerCase();
          if (
            text.includes("<rss") ||
            text.includes("<feed") ||
            text.includes("<channel") ||
            text.includes("<?xml")
          ) {
            let feedType: "rss" | "atom" | "unknown" = "unknown";
            if (text.includes("<rss")) feedType = "rss";
            else if (text.includes("<feed")) feedType = "atom";

            return { url: feedUrl, title: null, type: feedType } as DiscoveredFeed;
          }
        }
        return null;
      })
    );

    for (const feed of results) {
      if (feed) feeds.push(feed);
    }

    // Early exit if we found feeds
    if (feeds.length > 0) break;
  }

  return feeds;
}

/**
 * Parse RSS/Atom feed and extract metadata + items
 */
function parseFeed(xml: string, feedUrl: string): {
  metadata: FeedMetadata;
  items: FeedItem[];
  type: "rss" | "atom" | "unknown";
} | null {
  try {
    const parser = new XMLParser({
      ignoreAttributes: false,
      attributeNamePrefix: "@_",
    });
    const result = parser.parse(xml);

    // Handle RSS 2.0
    if (result.rss?.channel) {
      const channel = result.rss.channel;
      const items = Array.isArray(channel.item)
        ? channel.item
        : channel.item
          ? [channel.item]
          : [];

      return {
        type: "rss",
        metadata: {
          title: channel.title || null,
          description: channel.description || null,
          link: channel.link || null,
          language: channel.language || null,
          last_build_date: channel.lastBuildDate || channel.pubDate || null,
        },
        items: items.map((item: Record<string, unknown>) => ({
          title: (item.title as string) || null,
          link: (item.link as string) || null,
          pub_date: (item.pubDate as string) || null,
          content:
            (item["content:encoded"] as string) ||
            (item.content as string) ||
            null,
          description: (item.description as string) || null,
        })),
      };
    }

    // Handle Atom
    if (result.feed) {
      const feed = result.feed;
      const entries = Array.isArray(feed.entry)
        ? feed.entry
        : feed.entry
          ? [feed.entry]
          : [];

      // Get link - Atom can have multiple links
      let feedLink: string | null = null;
      if (Array.isArray(feed.link)) {
        const altLink = feed.link.find(
          (l: Record<string, string>) =>
            l["@_rel"] === "alternate" || !l["@_rel"]
        );
        feedLink = altLink?.["@_href"] || feed.link[0]?.["@_href"] || null;
      } else if (feed.link) {
        feedLink = feed.link["@_href"] || feed.link || null;
      }

      return {
        type: "atom",
        metadata: {
          title: typeof feed.title === "object" ? feed.title["#text"] : feed.title || null,
          description: feed.subtitle || null,
          link: feedLink,
          language: feed["@_xml:lang"] || null,
          last_build_date: feed.updated || null,
        },
        items: entries.map((entry: Record<string, unknown>) => {
          // Get entry link
          let entryLink: string | null = null;
          if (Array.isArray(entry.link)) {
            const altLink = (entry.link as Record<string, string>[]).find(
              (l) => l["@_rel"] === "alternate" || !l["@_rel"]
            );
            entryLink = altLink?.["@_href"] || (entry.link as Record<string, string>[])[0]?.["@_href"] || null;
          } else if (entry.link) {
            entryLink = (entry.link as Record<string, string>)["@_href"] || (entry.link as string) || null;
          }

          // Get content
          const content = entry.content
            ? typeof entry.content === "object"
              ? (entry.content as Record<string, string>)["#text"]
              : entry.content
            : null;

          return {
            title: typeof entry.title === "object"
              ? (entry.title as Record<string, string>)["#text"]
              : (entry.title as string) || null,
            link: entryLink,
            pub_date: (entry.published as string) || (entry.updated as string) || null,
            content: content as string | null,
            description: (entry.summary as string) || null,
          };
        }),
      };
    }

    // Handle RSS 1.0 (RDF)
    if (result["rdf:RDF"]) {
      const rdf = result["rdf:RDF"];
      const channel = rdf.channel;
      const items = Array.isArray(rdf.item)
        ? rdf.item
        : rdf.item
          ? [rdf.item]
          : [];

      return {
        type: "rss",
        metadata: {
          title: channel?.title || null,
          description: channel?.description || null,
          link: channel?.link || null,
          language: null,
          last_build_date: null,
        },
        items: items.map((item: Record<string, unknown>) => ({
          title: (item.title as string) || null,
          link: (item.link as string) || null,
          pub_date: (item["dc:date"] as string) || null,
          content:
            (item["content:encoded"] as string) ||
            (item.description as string) ||
            null,
          description: (item.description as string) || null,
        })),
      };
    }

    return null;
  } catch {
    return null;
  }
}

/**
 * Analyze if feed contains full content vs truncated summaries
 */
function analyzeFullContent(items: FeedItem[], sampleSize = 5): ContentAnalysis {
  const sample = items.slice(0, sampleSize);

  if (sample.length === 0) {
    return {
      has_full_content: false,
      average_content_length: 0,
      sample_size: 0,
    };
  }

  let fullContentCount = 0;
  let totalContentLength = 0;

  for (const item of sample) {
    const contentLength = (item.content || "").length;
    const descriptionLength = (item.description || "").length;

    totalContentLength += contentLength;

    // Full content indicators:
    // 1. Content > 500 characters
    // 2. Content > 1.5x description length
    const hasSubstantialContent = contentLength > 500;
    const contentLongerThanDesc = contentLength > descriptionLength * 1.5;

    if (hasSubstantialContent && contentLongerThanDesc) {
      fullContentCount++;
    }
  }

  return {
    has_full_content: fullContentCount / sample.length >= 0.6,
    average_content_length: Math.round(totalContentLength / sample.length),
    sample_size: sample.length,
  };
}

/**
 * Main discover handler
 */
async function handleDiscover(request: Request, env: Env): Promise<Response> {
  const config = getConfig(env);

  // Parse request body
  let body: DiscoverRequest;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ success: false, error: "Invalid JSON body" }, env, 400);
  }

  // Validate URL
  if (!body.url || typeof body.url !== "string") {
    return errorResponse("INVALID_URL", "URL is required", env);
  }

  const inputUrl = body.url.trim();
  const totalTimeout = Math.min(body.timeout || 20000, 45000);

  // Check if it's a username input
  if (isUsernameInput(inputUrl)) {
    return jsonResponse({
      success: true,
      platform_hint: true,
      input: inputUrl,
      suggestions: generatePlatformSuggestions(inputUrl),
    }, env);
  }

  // Normalize URL
  const normalizedUrl = normalizeUrl(inputUrl);

  // Check SSRF
  const ssrfCheck = isBlockedUrl(normalizedUrl);
  if (ssrfCheck.blocked) {
    return errorResponse("BLOCKED_URL", ssrfCheck.reason!, env);
  }

  // Detect input type
  let inputType = detectInputType(normalizedUrl);
  let workingUrl = normalizedUrl;

  // If article URL, extract homepage
  if (inputType === "article") {
    workingUrl = extractHomepage(normalizedUrl);
  }

  // Timeout budget allocation
  const homepageTimeout = Math.floor(totalTimeout * 0.3);
  const probeTimeout = Math.floor(totalTimeout * 0.4 / 3); // Per-batch timeout
  const feedParseTimeout = Math.floor(totalTimeout * 0.2);

  const maxSize = config.maxHtmlSize;

  try {
    let feeds: DiscoveredFeed[] = [];
    let images: DiscoverImages = { site_icon: null, og_image: null };
    let homepageHtml: string | null = null;

    // If input is a feed URL, parse it directly
    if (inputType === "feed") {
      const feedResult = await fetchWithTimeout(normalizedUrl, feedParseTimeout, maxSize);

      if (!feedResult.ok || !feedResult.text) {
        return jsonResponse({
          success: false,
          error: {
            code: "FETCH_FAILED",
            message: "Could not fetch the feed URL",
            details: feedResult.error,
          },
        }, env);
      }

      const parsed = parseFeed(feedResult.text, normalizedUrl);
      if (!parsed) {
        return jsonResponse({
          success: false,
          error: {
            code: "PARSE_FAILED",
            message: "Could not parse the feed",
          },
        }, env);
      }

      feeds = [{ url: normalizedUrl, title: parsed.metadata.title, type: parsed.type }];

      // Try to get images from the feed's link (homepage)
      if (parsed.metadata.link) {
        const homeResult = await fetchWithTimeout(parsed.metadata.link, homepageTimeout, maxSize);
        if (homeResult.ok && homeResult.text) {
          images = extractImagesFromHtml(homeResult.text, parsed.metadata.link);
        }
      }

      const contentAnalysis = analyzeFullContent(parsed.items);
      const recentPosts = parsed.items.slice(0, 3).map((item) => ({
        title: item.title,
        link: item.link,
        pub_date: item.pub_date,
      }));

      return jsonResponse({
        success: true,
        input_type: inputType,
        normalized_url: normalizedUrl,
        feeds,
        recommended_feed: normalizedUrl,
        metadata: parsed.metadata,
        images,
        content_analysis: contentAnalysis,
        recent_posts: recentPosts,
      }, env);
    }

    // Fetch homepage HTML
    const homepageResult = await fetchWithTimeout(workingUrl, homepageTimeout, maxSize);

    if (!homepageResult.ok || !homepageResult.text) {
      return jsonResponse({
        success: false,
        error: {
          code: "FETCH_FAILED",
          message: "Could not fetch the URL",
          details: homepageResult.error,
        },
      }, env);
    }

    homepageHtml = homepageResult.text;

    // Extract feeds from HTML
    feeds = extractFeedsFromHtml(homepageHtml, workingUrl);

    // Extract images from HTML
    images = extractImagesFromHtml(homepageHtml, workingUrl);

    // If no feeds found in HTML, probe common paths
    if (feeds.length === 0) {
      feeds = await probeCommonFeedPaths(workingUrl, probeTimeout, maxSize);
    }

    // If still no feeds, return with message
    if (feeds.length === 0) {
      return jsonResponse({
        success: true,
        input_type: inputType,
        normalized_url: normalizedUrl,
        feeds: [],
        recommended_feed: null,
        metadata: null,
        images,
        content_analysis: null,
        recent_posts: null,
        message: "No RSS or Atom feeds found for this URL",
      }, env);
    }

    // Parse the recommended feed (first one)
    const recommendedFeedUrl = feeds[0].url;
    const feedResult = await fetchWithTimeout(recommendedFeedUrl, feedParseTimeout, maxSize);

    let metadata: FeedMetadata | null = null;
    let contentAnalysis: ContentAnalysis | null = null;
    let recentPosts: Array<{ title: string | null; link: string | null; pub_date: string | null }> | null = null;

    if (feedResult.ok && feedResult.text) {
      const parsed = parseFeed(feedResult.text, recommendedFeedUrl);
      if (parsed) {
        metadata = parsed.metadata;
        contentAnalysis = analyzeFullContent(parsed.items);
        recentPosts = parsed.items.slice(0, 3).map((item) => ({
          title: item.title,
          link: item.link,
          pub_date: item.pub_date,
        }));

        // Update feed type if we now know it
        feeds[0].type = parsed.type;
        if (!feeds[0].title && parsed.metadata.title) {
          feeds[0].title = parsed.metadata.title;
        }
      }
    }

    return jsonResponse({
      success: true,
      input_type: inputType,
      normalized_url: normalizedUrl,
      feeds,
      recommended_feed: recommendedFeedUrl,
      metadata,
      images,
      content_analysis: contentAnalysis,
      recent_posts: recentPosts,
    }, env);
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return errorResponse("TIMEOUT", `Request timed out after ${totalTimeout}ms`, env);
    }
    return jsonResponse({
      success: false,
      error: {
        code: "DISCOVERY_FAILED",
        message: err instanceof Error ? err.message : "Unknown error",
      },
    }, env);
  }
}

// =============================================================================
// Main Handler
// =============================================================================

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      return corsResponse(env);
    }

    // Check API key (for all endpoints)
    if (!validateApiKey(request, env)) {
      return jsonResponse(
        { ok: false, error: "Invalid or missing API key" },
        env,
        401
      );
    }

    // Route requests
    switch (path) {
      case "/health":
        if (request.method !== "GET") {
          return jsonResponse({ error: "Method not allowed" }, env, 405);
        }
        return handleHealth(env);

      case "/fetch":
        if (request.method !== "POST") {
          return jsonResponse({ error: "Method not allowed" }, env, 405);
        }
        return handleFetch(request, env);

      case "/parse":
        if (request.method !== "POST") {
          return jsonResponse({ error: "Method not allowed" }, env, 405);
        }
        return handleParse(request, env);

      case "/discover":
        if (request.method !== "POST") {
          return jsonResponse({ error: "Method not allowed" }, env, 405);
        }
        return handleDiscover(request, env);

      default:
        return jsonResponse({ error: "Not found" }, env, 404);
    }
  },
};
