/** Backend timestamps are UTC ISO strings — render them in the browser's local timezone. */

function parseUtc(value: string): Date | null {
  let norm = value.trim();
  if (!norm) return null;
  if (!norm.includes("T")) norm = norm.replace(" ", "T");
  // ISO datetime without an explicit offset is produced by the backend/Sysmon as UTC.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(norm) && !/(Z|[+-]\d{2}:?\d{2})$/.test(norm)) {
    norm += "Z";
  }
  const date = new Date(norm);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** "2026-12-11T19:33:37+00:00" → local "HH:MM:SS" (24h). */
export function fmtTime(value: unknown): string {
  const raw = String(value || "").trim();
  if (!raw) return "-";
  const date = parseUtc(raw);
  if (!date) return raw.length >= 19 ? raw.slice(11, 19) : raw;
  return date.toLocaleTimeString("en-GB", { hour12: false });
}

/** "2026-12-11T19:33:37+00:00" → local "YYYY-MM-DD HH:MM:SS". */
export function fmtDateTime(value: unknown): string {
  const raw = String(value || "").trim();
  if (!raw) return "-";
  const date = parseUtc(raw);
  if (!date) return raw;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}
