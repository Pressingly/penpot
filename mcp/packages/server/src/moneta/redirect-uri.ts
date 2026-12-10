/**
 * Moneta fork — DCR redirect-URI allow-list (MCP_ALLOWED_CLIENT_REDIRECT_URIS).
 *
 * Entry syntax, shared with the FastMCP servers where they agree:
 *
 *   http://localhost:*               any loopback port, any path (RFC 8252)
 *   https://claude.ai/*              exact host, any path
 *   https://*.example.com/cb         exactly one extra DNS label (a.example.com, never
 *                                    example.com, a.b.example.com or evil-example.com)
 *   https://app.example.com/auth/*   exact host, glob path
 *
 * Stricter than FastMCP: a host wildcard covers one label, and only as the whole
 * leftmost label in front of at least two literal labels. Any other "*" in a host
 * (`*`, `*.com`, `app-*.example.com`, `a.*.example.com`) is an invalid entry, as are
 * userinfo, a query or fragment, and a non-numeric port. Invalid entries are reported
 * by compileRedirectAllowList and match nothing. Candidate URIs carrying userinfo or a
 * fragment never match.
 */

import { isIP } from "node:net";

export type HostPattern = { kind: "exact"; host: string } | { kind: "oneLabel"; suffix: string };

export interface RedirectPattern {
    scheme: string;
    host: HostPattern;
    port: string | null;
    path: string;
}

export type ParsedRedirectPattern = { ok: true; pattern: RedirectPattern } | { ok: false; reason: string };

export interface RejectedRedirectPattern {
    entry: string;
    reason: string;
}

export interface CompiledRedirectAllowList {
    patterns: RedirectPattern[];
    rejected: RejectedRedirectPattern[];
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
const SCHEME_PREFIX = /^([a-z][a-z0-9+.-]*):\/\//i;
const PATTERN_PORT = /^(\*|0|[1-9]\d{0,4})$/;
const MAX_PORT = 65535;
const SPECIAL_SCHEME_PORTS: Record<string, string> = { http: "80", https: "443", ws: "80", wss: "443", ftp: "21" };
const HOST_LABEL = /^[a-z0-9_-]+$/;
const NUMERIC_LABEL = /^\d+$/;

function invalid(reason: string): ParsedRedirectPattern {
    return { ok: false, reason };
}

function splitHostPort(netloc: string): { host: string; port: string | null } | null {
    if (netloc.startsWith("[")) {
        const end = netloc.indexOf("]");
        if (end === -1) {
            return null;
        }
        const after = netloc.slice(end + 1);
        if (after !== "" && !after.startsWith(":")) {
            return null;
        }
        return { host: netloc.slice(1, end), port: after === "" ? null : after.slice(1) };
    }
    const colon = netloc.lastIndexOf(":");
    if (colon === -1) {
        return { host: netloc, port: null };
    }
    return { host: netloc.slice(0, colon), port: netloc.slice(colon + 1) };
}

function parseHostPattern(host: string): HostPattern | string {
    if (!host) {
        return "empty host";
    }
    if (!host.includes("*")) {
        return { kind: "exact", host };
    }
    if (!host.startsWith("*.")) {
        return "a host wildcard must be the whole leftmost label, as in *.example.com";
    }
    const suffix = host.slice(2);
    const labels = suffix.split(".");
    if (labels.some((label) => !HOST_LABEL.test(label))) {
        return "a host wildcard may appear only once, followed by plain DNS labels";
    }
    if (labels.length < 2) {
        return "a host wildcard needs at least two literal labels after it";
    }
    if (NUMERIC_LABEL.test(labels[labels.length - 1])) {
        return "a host wildcard cannot cover an IP address";
    }
    return { kind: "oneLabel", suffix };
}

/** Parses one allow-list entry, or explains why it can never match. */
export function parseRedirectPattern(entry: string): ParsedRedirectPattern {
    const schemeMatch = SCHEME_PREFIX.exec(entry);
    if (!schemeMatch) {
        return invalid("missing scheme://");
    }
    if (entry.includes("?") || entry.includes("#")) {
        return invalid("a query or fragment is not supported");
    }
    const rest = entry.slice(schemeMatch[0].length);
    const slash = rest.indexOf("/");
    const netloc = slash === -1 ? rest : rest.slice(0, slash);
    if (netloc.includes("@")) {
        return invalid("userinfo is not allowed");
    }
    const hostPort = splitHostPort(netloc);
    if (!hostPort) {
        return invalid("malformed host");
    }
    if (hostPort.port !== null && !isValidPatternPort(hostPort.port)) {
        return invalid("the port must be * or a number from 0 to 65535 without leading zeros");
    }
    const host = parseHostPattern(hostPort.host.toLowerCase());
    if (typeof host === "string") {
        return invalid(host);
    }
    const pattern: RedirectPattern = {
        scheme: schemeMatch[1].toLowerCase(),
        host,
        port: hostPort.port,
        path: slash === -1 ? "" : rest.slice(slash),
    };
    return survivesUrlParsing(pattern) ? { ok: true, pattern } : invalid(NOT_CANONICAL);
}

const NOT_CANONICAL =
    "a URI never parses to this host, port or path (write IDN hosts in punycode, IPv4 in dotted form, " +
    "and percent-encode the path)";

function isValidPatternPort(port: string): boolean {
    return PATTERN_PORT.test(port) && (port === "*" || Number(port) <= MAX_PORT);
}

function probeHost(host: HostPattern): string {
    return host.kind === "exact" ? host.host : `x.${host.suffix}`;
}

/**
 * Candidates are compared after WHATWG URL parsing, so a pattern whose literal
 * parts do not come back unchanged from the same parser could never match.
 */
function survivesUrlParsing(pattern: RedirectPattern): boolean {
    const host = probeHost(pattern.host);
    const literalPort = pattern.port === null || pattern.port === "*" ? null : pattern.port;
    const path = pattern.path.replaceAll("*", "x");
    const authority = (host.includes(":") ? `[${host}]` : host) + (literalPort === null ? "" : `:${literalPort}`);
    let probe: URL;
    try {
        probe = new URL(`${pattern.scheme}://${authority}${path}`);
    } catch {
        return false;
    }
    return (
        normalisedHostname(probe) === host &&
        probe.port === canonicalPort(pattern.scheme, literalPort) &&
        (path === "" || probe.pathname === path)
    );
}

function canonicalPort(scheme: string, port: string | null): string {
    return port === null || port === SPECIAL_SCHEME_PORTS[scheme] ? "" : port;
}

function normalisedHostname(url: URL): string {
    return url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
}

/** Splits raw entries into usable patterns and rejected ones; rejected entries are dropped, never widened. */
export function compileRedirectAllowList(entries: readonly string[]): CompiledRedirectAllowList {
    const patterns: RedirectPattern[] = [];
    const rejected: RejectedRedirectPattern[] = [];
    for (const entry of entries) {
        const parsed = parseRedirectPattern(entry);
        if (parsed.ok) {
            patterns.push(parsed.pattern);
        } else {
            rejected.push({ entry, reason: parsed.reason });
        }
    }
    return { patterns, rejected };
}

/** fnmatch-style glob where "*" spans any characters, including "/"; matched without a regex. */
export function globMatch(value: string, pattern: string): boolean {
    let v = 0;
    let p = 0;
    let starAt = -1;
    let resumeAt = 0;
    while (v < value.length) {
        if (p < pattern.length && pattern[p] === "*") {
            starAt = p++;
            resumeAt = v;
        } else if (p < pattern.length && pattern[p] === value[v]) {
            p++;
            v++;
        } else if (starAt !== -1) {
            p = starAt + 1;
            v = ++resumeAt;
        } else {
            return false;
        }
    }
    while (p < pattern.length && pattern[p] === "*") {
        p++;
    }
    return p === pattern.length;
}

function matchHost(uriHost: string, pattern: HostPattern): boolean {
    if (pattern.kind === "exact") {
        return uriHost === pattern.host;
    }
    if (isIP(uriHost) !== 0) {
        return false;
    }
    const dot = uriHost.indexOf(".");
    if (dot === -1) {
        return false;
    }
    return HOST_LABEL.test(uriHost.slice(0, dot)) && uriHost.slice(dot + 1) === pattern.suffix;
}

function matchPort(uriPort: string, pattern: RedirectPattern): boolean {
    if (pattern.port === "*") {
        return true;
    }
    const loopbackAnyPort =
        pattern.port === null && pattern.host.kind === "exact" && LOOPBACK_HOSTS.has(pattern.host.host);
    if (loopbackAnyPort) {
        return true;
    }
    return uriPort === canonicalPort(pattern.scheme, pattern.port);
}

function matchPath(uriPath: string, patternPath: string): boolean {
    if (patternPath === "" || patternPath === "/") {
        return true;
    }
    return globMatch(uriPath || "/", patternPath);
}

function parseCandidate(uri: string): URL | null {
    if (uri.includes("#")) {
        return null;
    }
    try {
        const parsed = new URL(uri);
        return parsed.username || parsed.password ? null : parsed;
    } catch {
        return null;
    }
}

export function matchesRedirectPattern(uri: string, pattern: RedirectPattern): boolean {
    const candidate = parseCandidate(uri);
    if (!candidate) {
        return false;
    }
    const scheme = candidate.protocol.replace(/:$/, "").toLowerCase();
    const host = normalisedHostname(candidate);
    return (
        scheme === pattern.scheme &&
        matchHost(host, pattern.host) &&
        matchPort(candidate.port, pattern) &&
        matchPath(candidate.pathname, pattern.path)
    );
}

/** `null` means MCP_ALLOWED_CLIENT_REDIRECT_URIS is unset (allow all); an empty list allows nothing. */
export function redirectUriAllowed(uri: string, allowList: readonly RedirectPattern[] | null): boolean {
    if (allowList === null) {
        return true;
    }
    return allowList.some((pattern) => matchesRedirectPattern(uri, pattern));
}
