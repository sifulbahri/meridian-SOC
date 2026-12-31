export type ImportFileFormat = 'txt' | 'csv';

export interface ParsedIpImportResult {
  format: ImportFileFormat;
  fileName: string;
  totalLines: number;
  headers: string[];
  detectedIpColumn: string | null;
  selectedColumn: string;
  validIps: string[];
  publicIps: string[];
  privateIps: string[];
  duplicateCount: number;
  invalidEntries: string[];
  truncatedCount: number;
  rawRows: string[][];
}

export const MAX_IP_IMPORT_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_IP_BATCH_SIZE = 50;

const IP_HEADER_PATTERN =
  /^(ip|ip[_\s-]?addr(ess)?|src[_\s-]?ip|source[_\s-]?ip|dst[_\s-]?ip|dest(ination)?[_\s-]?ip|client[_\s-]?ip|remote[_\s-]?ip|ioc|indicator|address|host[_\s-]?ip|attacker[_\s-]?ip)$/i;

const IPV4_EXACT =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

const IPV4_EXTRACT =
  /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

// Pragmatic IPv6 check (full, compressed, and ::1)
export function isValidIpv6(raw: string): boolean {
  const value = raw.trim();
  if (!value.includes(':') || value.length > 45 || /[^0-9a-fA-F:.]/.test(value)) {
    return false;
  }
  const parts = value.split('::');
  if (parts.length > 2) return false;
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const validGroup = (g: string) => /^[0-9a-fA-F]{1,4}$/.test(g);
  if (parts.length === 1) {
    return left.length === 8 && left.every(validGroup);
  }
  return left.length + right.length < 8 && left.every(validGroup) && right.every(validGroup);
}

export function isValidIp(raw: string): boolean {
  const v = raw.trim();
  return IPV4_EXACT.test(v) || isValidIpv6(v);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const v = ip.trim().toLowerCase();
  if (IPV4_EXACT.test(v)) {
    const [a, b, c] = v.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (v === '::1' || v === '::') return true;
  if (v.startsWith('fe80:') || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('ff')) {
    return true;
  }
  return false;
}

function stripPortAndWrapping(token: string): string {
  let cleaned = token.trim().replace(/^["'`(<[{]+|["'`>\])}.,;]+$/g, '');
  // Bracketed IPv6 with port: [2001:db8::1]:443
  const bracketV6 = cleaned.match(/^\[([0-9a-fA-F:]+)\](?::\d+)?$/);
  if (bracketV6) return bracketV6[1];
  // IPv4 with port: 1.2.3.4:443
  const v4Port = cleaned.match(/^((?:\d{1,3}\.){3}\d{1,3}):\d+$/);
  if (v4Port) return v4Port[1];
  return cleaned;
}

/**
 * RFC 4180-aware CSV parser supporting quoted fields, escaped quotes, and CRLF/LF.
 */
export function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',' || ch === ';' || ch === '\t') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i++;
      row.push(field.trim());
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field.trim());
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  row.push(field.trim());
  if (row.some((c) => c.length > 0)) rows.push(row);
  return rows;
}

function finalizeIpList(
  candidates: string[],
  invalidEntries: string[],
  maxBatch: number
): {
  validIps: string[];
  publicIps: string[];
  privateIps: string[];
  duplicateCount: number;
  truncatedCount: number;
  invalidEntries: string[];
} {
  const seen = new Set<string>();
  const allValid: string[] = [];
  let duplicateCount = 0;

  for (const raw of candidates) {
    const clean = stripPortAndWrapping(raw);
    if (!clean) continue;
    if (!isValidIp(clean)) {
      if (invalidEntries.length < 25) invalidEntries.push(clean);
      continue;
    }
    const key = clean.toLowerCase();
    if (seen.has(key)) {
      duplicateCount++;
      continue;
    }
    seen.add(key);
    allValid.push(clean);
  }

  const truncatedCount = Math.max(0, allValid.length - maxBatch);
  const validIps = allValid.slice(0, maxBatch);
  const publicIps = validIps.filter((ip) => !isPrivateOrReservedIp(ip));
  const privateIps = validIps.filter((ip) => isPrivateOrReservedIp(ip));

  return {
    validIps,
    publicIps,
    privateIps,
    duplicateCount,
    truncatedCount,
    invalidEntries,
  };
}

export function extractIpsFromCsvRows(
  rows: string[][],
  headers: string[],
  selectedColumn: string,
  maxBatch: number = MAX_IP_BATCH_SIZE
): ReturnType<typeof finalizeIpList> {
  const dataRows = headers.length > 0 ? rows.slice(1) : rows;
  const candidates: string[] = [];
  const invalidEntries: string[] = [];

  if (selectedColumn !== '__auto__' && headers.includes(selectedColumn)) {
    const colIdx = headers.indexOf(selectedColumn);
    for (const row of dataRows) {
      const cell = (row[colIdx] || '').trim();
      if (!cell) continue;
      const cleaned = stripPortAndWrapping(cell);
      if (isValidIp(cleaned)) {
        candidates.push(cleaned);
      } else {
        const embedded = cell.match(IPV4_EXTRACT);
        if (embedded && embedded.length > 0) {
          candidates.push(...embedded);
        } else if (invalidEntries.length < 25) {
          invalidEntries.push(cell.slice(0, 48));
        }
      }
    }
  } else {
    for (const row of dataRows) {
      let rowHadIp = false;
      for (const cell of row) {
        const cleaned = stripPortAndWrapping(cell);
        if (isValidIp(cleaned)) {
          candidates.push(cleaned);
          rowHadIp = true;
        } else {
          const embedded = cell.match(IPV4_EXTRACT);
          if (embedded && embedded.length > 0) {
            candidates.push(...embedded);
            rowHadIp = true;
          }
        }
      }
      if (!rowHadIp && row[0] && invalidEntries.length < 25) {
        invalidEntries.push(row[0].slice(0, 48));
      }
    }
  }

  return finalizeIpList(candidates, invalidEntries, maxBatch);
}

export function parseIpFileContent(
  content: string,
  fileName: string,
  maxBatch: number = MAX_IP_BATCH_SIZE
): ParsedIpImportResult {
  const sanitizedContent = content.replace(/^\uFEFF/, '');
  const ext = fileName.toLowerCase().endsWith('.csv') ? 'csv' : 'txt';
  const lines = sanitizedContent.split(/\r?\n/);

  if (ext === 'csv') {
    const rows = parseCsvRows(sanitizedContent);
    if (rows.length === 0) {
      return {
        format: 'csv',
        fileName,
        totalLines: lines.length,
        headers: [],
        detectedIpColumn: null,
        selectedColumn: '__auto__',
        validIps: [],
        publicIps: [],
        privateIps: [],
        duplicateCount: 0,
        invalidEntries: [],
        truncatedCount: 0,
        rawRows: [],
      };
    }

    const firstRow = rows[0];
    const firstRowHasOnlyIps = firstRow.every((c) => !c || isValidIp(stripPortAndWrapping(c)));
    const headers = firstRowHasOnlyIps ? [] : firstRow.map((h, i) => h || `column_${i + 1}`);
    const detectedIpColumn =
      headers.find((h) => IP_HEADER_PATTERN.test(h.trim())) ||
      headers.find((_, idx) => {
        const sampleRows = rows.slice(1, Math.min(rows.length, 6));
        return sampleRows.some((r) => isValidIp(stripPortAndWrapping(r[idx] || '')));
      }) ||
      null;

    const selectedColumn = detectedIpColumn || '__auto__';
    const extracted = extractIpsFromCsvRows(rows, headers, selectedColumn, maxBatch);

    return {
      format: 'csv',
      fileName,
      totalLines: lines.length,
      headers,
      detectedIpColumn,
      selectedColumn,
      rawRows: rows,
      ...extracted,
    };
  }

  // TXT parsing: line-by-line, ignoring comments, supporting delimited lists & embedded IPv4
  const candidates: string[] = [];
  const invalidEntries: string[] = [];

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    const tokens = trimmed.split(/[\s,;|\t]+/).filter(Boolean);
    for (const tok of tokens) {
      const cleaned = stripPortAndWrapping(tok);
      if (isValidIp(cleaned)) {
        candidates.push(cleaned);
      } else {
        const embedded = tok.match(IPV4_EXTRACT);
        if (embedded && embedded.length > 0) {
          candidates.push(...embedded);
        } else if (tokens.length === 1 && invalidEntries.length < 25) {
          invalidEntries.push(cleaned.slice(0, 48));
        }
      }
    }
  }

  const extracted = finalizeIpList(candidates, invalidEntries, maxBatch);

  return {
    format: 'txt',
    fileName,
    totalLines: lines.length,
    headers: [],
    detectedIpColumn: null,
    selectedColumn: '__auto__',
    rawRows: [],
    ...extracted,
  };
}

export function neutralizeCsvCell(value: string | number | undefined): string {
  if (typeof value === 'number') return String(value);
  const str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str) && !/^-\d+(\.\d+)?$/.test(str)) {
    return `'${str}`;
  }
  return str;
}

export const SAMPLE_TXT_CONTENT = `# Meridian SOC — Sample IP Enrichment List (.txt)
# One IP per line, or comma/space separated. Comments starting with # are ignored.
185.220.101.47
45.155.205.93
198.51.100.77
91.240.118.172
10.24.18.42
8.8.8.8
`;

export const SAMPLE_CSV_CONTENT = `ip_address,source,hostname,note
185.220.101.47,Huawei WAF,WAF-EDGE-01,Repeated SQLi probing
45.155.205.93,Linux Server,LNX-BASTION-01,SSH brute force source
198.51.100.77,Firewall,FW-EDGE-01,Suspicious outbound destination
91.240.118.172,SentinelOne,WKSTN-FIN-014,External beacon check
10.24.18.42,Internal,WKSTN-OPS-019,RFC1918 private host
8.8.8.8,DNS,DNS-RESOLVER-01,Reference public resolver
`;
