import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { RuleCatalog, Ruleset } from "../types";

const TECHNIQUES = [
  "Process Hollowing (no-unmap)",
  "Process Hollowing",
  "Process Ghosting",
  "Process Doppelganging",
  "PE Injection",
  "Shellcode Injection",
  "DLL Injection from Disk",
  "Reflective DLL Injection",
  "Manual Mapping",
  "APC Injection",
  "Early Bird",
  "Thread Execution Hijacking",
  "Threadless Inject",
  "IAT Hooking",
  "Hook Injection",
  "Fiber Injection",
  "Threadpool Injection",
  "PoolParty",
  "PROPagate",
  "Enum Callback",
  "Extra Window Memory",
  "Atom Injection",
  "Instrumentation Callback",
  "Local Self Inject",
  "Custom",
];

type ChainStep = { op: string; api: string };

function stepOptions(rules: Ruleset) {
  return [
    ...rules.alloc.map((api) => ({ value: `alloc::${api}`, label: `alloc · ${api}`, group: "Allocate" })),
    ...rules.write.map((api) => ({ value: `write::${api}`, label: `write · ${api}`, group: "Write" })),
    ...rules.exec.map((api) => ({ value: `exec::${api}`, label: `exec · ${api}`, group: "Execute" })),
  ];
}

function updateChain(rules: Ruleset, index: number, patch: Record<string, unknown>) {
  const chains = [...(rules.chains || [])];
  chains[index] = { ...chains[index], ...patch };
  return chains;
}

const BUCKETS = [
  { key: "alloc" as const, label: "Allocate", color: "var(--op-alloc)" },
  { key: "write" as const, label: "Write", color: "var(--op-write)" },
  { key: "exec" as const, label: "Execute", color: "var(--op-exec)" },
];

function ChainStepSelect({
  rules,
  onAdd,
}: {
  rules: Ruleset;
  onAdd: (op: string, api: string) => void;
}) {
  const [value, setValue] = useState("");
  const options = stepOptions(rules);
  const groups = ["Allocate", "Write", "Execute"];

  return (
    <select
      className="mono"
      value={value}
      onChange={(e) => {
        const picked = e.target.value;
        if (!picked) return;
        const [op, api] = picked.split("::");
        if (op && api) onAdd(op, api);
        setValue("");
      }}
      style={{
        background: "var(--panel)",
        border: "1px dashed var(--border)",
        borderRadius: 7,
        padding: "5px 8px",
        fontSize: 11,
        color: "var(--muted)",
        cursor: "pointer",
      }}
    >
      <option value="">+ step…</option>
      {groups.map((group) => (
        <optgroup key={group} label={group}>
          {options
            .filter((item) => item.group === group)
            .map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
        </optgroup>
      ))}
    </select>
  );
}

function compactValue(value: unknown): string {
  if (Array.isArray(value)) return value.map(compactValue).join(", ");
  if (value && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>)
      .map(([key, item]) => `${key}=${compactValue(item)}`)
      .join("; ");
  }
  return String(value ?? "");
}

function matchSummary(match: Record<string, unknown> | undefined): string {
  if (!match) return "";
  return Object.entries(match)
    .map(([key, value]) => `${key}: ${compactValue(value)}`)
    .join(" · ");
}

function ruleMatchesQuery(rule: Record<string, unknown>, query: string): boolean {
  if (!query) return true;
  return JSON.stringify(rule).toLowerCase().includes(query);
}

function CatalogRuleTable({
  rules,
  query,
  kind,
}: {
  rules: Record<string, unknown>[];
  query: string;
  kind: "postex" | "classifier";
}) {
  const filtered = rules.filter((rule) => ruleMatchesQuery(rule, query));
  return (
    <div style={{ overflow: "auto", border: "1px solid var(--border)", borderRadius: 10 }}>
      <div
        className="mono"
        style={{
          display: "grid",
          gridTemplateColumns: kind === "postex" ? "160px 1.2fr 130px 90px 1.6fr" : "170px 1.1fr 150px 80px 1.8fr",
          gap: 12,
          minWidth: 900,
          padding: "10px 12px",
          borderBottom: "1px solid var(--border)",
          color: "var(--dim)",
          fontSize: 10,
          letterSpacing: ".06em",
          background: "var(--hole)",
        }}
      >
        <div>ID</div>
        <div>{kind === "postex" ? "RULE" : "LABEL"}</div>
        <div>{kind === "postex" ? "PHASE / MITRE" : "TECHNIQUE / GROUP"}</div>
        <div>{kind === "postex" ? "SEVERITY" : "STATE"}</div>
        <div>{kind === "postex" ? "MATCH" : "MATCH / GATES"}</div>
      </div>
      <div style={{ minWidth: 900, maxHeight: 420, overflow: "auto" }}>
        {filtered.map((rule) => {
          const id = String(rule.id || "");
          const title = String(rule.name || rule.label || id);
          const secondary = kind === "postex"
            ? `${String(rule.phase || "")}${rule.mitre ? ` · ${String(rule.mitre)}` : ""}`
            : `${String(rule.technique || "")}${rule.group ? ` · ${String(rule.group)}` : ""}`;
          const state = kind === "postex"
            ? String(rule.severity || "").toUpperCase()
            : rule.enabled === false ? "disabled" : "enabled";
          const summary = kind === "postex"
            ? matchSummary(rule.match as Record<string, unknown>)
            : `${String(rule.match_summary || "")}${rule.gate_summary ? ` · ${String(rule.gate_summary)}` : ""}`;
          return (
            <div
              key={`${kind}-${id}`}
              title={String(rule.description || "")}
              style={{
                display: "grid",
                gridTemplateColumns: kind === "postex" ? "160px 1.2fr 130px 90px 1.6fr" : "170px 1.1fr 150px 80px 1.8fr",
                gap: 12,
                padding: "10px 12px",
                borderBottom: "1px solid var(--border)",
                fontSize: 12,
                alignItems: "start",
              }}
            >
              <div className="mono" style={{ color: "var(--accentText)", wordBreak: "break-all" }}>{id}</div>
              <div style={{ fontWeight: 600 }}>{title}</div>
              <div className="mono" style={{ color: "var(--dim)", fontSize: 11 }}>{secondary}</div>
              <div>
                <span className="chip" style={{ fontSize: 10 }}>
                  {state}
                  {kind === "postex" && rule.auto_kill ? " · AK" : ""}
                </span>
              </div>
              <div className="mono" style={{ color: "var(--dim)", fontSize: 11, lineHeight: 1.5 }}>
                {summary || "—"}
              </div>
            </div>
          );
        })}
        {!filtered.length ? (
          <div style={{ padding: 16, color: "var(--dim)", fontSize: 12.5 }}>Không có rule nào khớp bộ lọc.</div>
        ) : null}
      </div>
    </div>
  );
}

type Props = {
  rules: Ruleset;
  onChange: (rules: Ruleset) => void;
  onSave: () => void;
  onReset: () => void;
};

export function RulesView({ rules, onChange, onSave, onReset }: Props) {
  const [savedFlash, setSavedFlash] = useState(false);
  const [buf, setBuf] = useState<Record<string, string>>({ alloc: "", write: "", exec: "", folder: "", allow: "" });
  const [catalog, setCatalog] = useState<RuleCatalog | null>(null);
  const [catalogError, setCatalogError] = useState("");
  const [catalogQuery, setCatalogQuery] = useState("");

  useEffect(() => {
    let active = true;
    api.ruleCatalog()
      .then((payload) => {
        if (active) setCatalog(payload);
      })
      .catch((error) => {
        if (active) setCatalogError(error instanceof Error ? error.message : String(error));
      });
    return () => {
      active = false;
    };
  }, []);

  function addApi(bucket: "alloc" | "write" | "exec") {
    const api = buf[bucket]?.trim();
    if (!api || rules[bucket].includes(api)) return;
    onChange({ ...rules, [bucket]: [...rules[bucket], api] });
    setBuf({ ...buf, [bucket]: "" });
  }

  function removeApi(bucket: "alloc" | "write" | "exec", api: string) {
    onChange({ ...rules, [bucket]: rules[bucket].filter((item) => item !== api) });
  }

  function addFolder() {
    const folder = buf.folder?.trim();
    if (!folder || rules.folders.includes(folder)) return;
    onChange({ ...rules, folders: [...rules.folders, folder] });
    setBuf({ ...buf, folder: "" });
  }

  function addAllow() {
    const cidr = buf.allow?.trim();
    if (!cidr || rules.allowlist.includes(cidr)) return;
    onChange({ ...rules, allowlist: [...rules.allowlist, cidr] });
    setBuf({ ...buf, allow: "" });
  }

  function save() {
    onSave();
    setSavedFlash(true);
    window.setTimeout(() => setSavedFlash(false), 1800);
  }

  return (
    <div style={{ width: "100%", maxWidth: "none", display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="badge">ADMIN ONLY</span>
        <span style={{ color: "var(--dim)", fontSize: 12 }}>applied live, no rebuild</span>
        {savedFlash ? <span style={{ marginLeft: "auto", color: "var(--op-alloc)" }}>saved</span> : null}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 16 }}>
        {BUCKETS.map(({ key, label, color }) => (
          <div key={key} className="card">
            <div style={{ fontFamily: "Space Grotesk", fontWeight: 600, color, marginBottom: 12 }}>{label}</div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 12, maxHeight: 260, overflow: "auto" }}>
              {rules[key].map((api) => (
                <span key={api} className="chip">
                  {api}
                  <button type="button" className="chip-x" onClick={() => removeApi(key, api)}>
                    ×
                  </button>
                </span>
              ))}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                className="field-input"
                style={{ margin: 0, flex: 1 }}
                placeholder="Add API…"
                value={buf[key]}
                onChange={(e) => setBuf({ ...buf, [key]: e.target.value })}
              />
              <button type="button" className="btn-brand" onClick={() => addApi(key)}>
                +
              </button>
            </div>
          </div>
        ))}
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 10 }}>
          <div style={{ fontFamily: "Space Grotesk", fontWeight: 600, fontSize: 16 }}>Support sensor hooks</div>
          <span className="mono" style={{ marginLeft: "auto", color: "var(--dim)", fontSize: 11 }}>
            {catalog?.hooks.support.length ?? "…"} APIs · read-only
          </span>
        </div>
        <div style={{ fontSize: 12.5, color: "var(--dim)", marginBottom: 12 }}>
          API quan sát hỗ trợ (spawn, handle, module-load, file/registry/context) đóng vai trò context cho correlation;
          không tính là primitive alloc/write/execute.
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, maxHeight: 180, overflow: "auto" }}>
          {(catalog?.hooks.support || []).map((name) => (
            <span key={name} className="chip" style={{ opacity: 0.78 }}>
              {name}
            </span>
          ))}
        </div>
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 4 }}>
          <div style={{ fontFamily: "Space Grotesk", fontWeight: 600, fontSize: 16 }}>Named detection chains</div>
          <button
            type="button"
            className="btn-ghost"
            style={{ marginLeft: "auto", fontSize: 12.5, fontWeight: 600, color: "var(--accentText)" }}
            onClick={() =>
              onChange({
                ...rules,
                chains: [...(rules.chains || []), { name: "New chain", tech: "Custom", steps: [] }],
              })
            }
          >
            + Add chain
          </button>
        </div>
        <div style={{ fontSize: 12.5, color: "var(--dim)", marginBottom: 18 }}>
          Đặt tên cho từng chuỗi primitive và gán kỹ thuật — tên này hiện trên finding.
        </div>
        <div
          className="mono"
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 210px 32px",
            gap: "10px 12px",
            fontSize: 10,
            letterSpacing: ".06em",
            color: "var(--dim)",
            padding: "0 2px 8px",
          }}
        >
          <div>CHAIN NAME · MATCH</div>
          <div>TECHNIQUE</div>
          <div />
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {(rules.chains || []).map((chain, index) => {
            const steps = ((chain.steps as ChainStep[]) || []);
            return (
              <div
                key={index}
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 210px 32px",
                  gap: 12,
                  alignItems: "start",
                  padding: "12px 14px",
                  border: "1px solid var(--border)",
                  borderRadius: 12,
                  background: "var(--hole)",
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                  <input
                    className="field-input"
                    style={{ margin: 0, fontWeight: 600 }}
                    placeholder="Chain name"
                    value={String(chain.name || "")}
                    onChange={(e) => onChange({ ...rules, chains: updateChain(rules, index, { name: e.target.value }) })}
                  />
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                    {steps.map((step, stepIndex) => (
                      <span key={`${step.op}-${step.api}-${stepIndex}`} className={`chip chip-${step.op}`}>
                        {step.op} · {step.api}
                        <button
                          type="button"
                          className="btn-ghost"
                          style={{ padding: 0, minWidth: 0, border: "none", color: "inherit", opacity: 0.6, fontSize: 13 }}
                          onClick={() => {
                            const nextSteps = steps.filter((_, i) => i !== stepIndex);
                            onChange({ ...rules, chains: updateChain(rules, index, { steps: nextSteps }) });
                          }}
                        >
                          ×
                        </button>
                      </span>
                    ))}
                    <ChainStepSelect
                      rules={rules}
                      onAdd={(op, api) => {
                        onChange({
                          ...rules,
                          chains: updateChain(rules, index, { steps: [...steps, { op, api }] }),
                        });
                      }}
                    />
                  </div>
                </div>
                <select
                  className="field-input mono"
                  style={{ margin: 0, fontSize: 11, fontWeight: 600, color: "var(--accentText)" }}
                  value={String(chain.tech || TECHNIQUES[0])}
                  onChange={(e) => onChange({ ...rules, chains: updateChain(rules, index, { tech: e.target.value }) })}
                >
                  {TECHNIQUES.map((tech) => (
                    <option key={tech} value={tech}>
                      {tech}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn-ghost"
                  style={{ padding: "2px 0", fontSize: 16, color: "var(--dim)" }}
                  onClick={() => onChange({ ...rules, chains: (rules.chains || []).filter((_, i) => i !== index) })}
                >
                  ×
                </button>
              </div>
            );
          })}
          {!rules.chains?.length ? (
            <div style={{ color: "var(--dim)", fontSize: 12.5, padding: "8px 2px" }}>
              Chưa có chain — bấm <strong>+ Add chain</strong> để thêm chuỗi primitive.
            </div>
          ) : null}
        </div>
      </div>

      <div className="card" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        <div>
          <div style={{ fontFamily: "Space Grotesk", fontWeight: 600, fontSize: 16, marginBottom: 20 }}>Correlation logic</div>
          <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 18 }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div className="toggle-title">Minimum primitives to flag</div>
              <div className="toggle-desc">Số thao tác allocate / write / execute cùng chain để coi là injection.</div>
            </div>
            <div className="segmented" role="group" aria-label="Minimum primitives">
              {[2, 3].map((value) => (
                <button
                  key={value}
                  type="button"
                  className={`segmented-btn${Number(rules.min_primitives) === value ? " active" : ""}`}
                  onClick={() => onChange({ ...rules, min_primitives: value })}
                >
                  {value} of 3
                </button>
              ))}
            </div>
          </div>
          <div style={{ fontSize: 12, color: "var(--dim)", marginBottom: 4 }}>
            Thay đổi có hiệu lực sau khi bấm <strong>Save ruleset</strong> (agent nhận policy mới ở lần ingest tiếp theo).
          </div>
          <div className="toggle-row">
            <div className="toggle-copy">
              <div className="toggle-title">Memory-range congruence</div>
              <div className="toggle-desc">Chỉ nối các thao tác trên cùng khoảng địa chỉ [α, α+β].</div>
            </div>
            <button
              type="button"
              className={`toggle-switch${rules.congruence ? " on" : ""}`}
              aria-pressed={rules.congruence}
              onClick={() => onChange({ ...rules, congruence: !rules.congruence })}
            >
              <span className="toggle-knob" />
            </button>
          </div>
          <div className="toggle-row">
            <div className="toggle-copy">
              <div className="toggle-title">Temporal ordering</div>
              <div className="toggle-desc">alloc → write → execute (cho phép hoán vị hợp lệ).</div>
            </div>
            <button
              type="button"
              className={`toggle-switch${rules.temporal ? " on" : ""}`}
              aria-pressed={rules.temporal}
              onClick={() => onChange({ ...rules, temporal: !rules.temporal })}
            >
              <span className="toggle-knob" />
            </button>
          </div>
        </div>
        <div>
          <div style={{ marginBottom: 8 }}>Monitoring</div>
          <label style={{ display: "block", marginBottom: 8 }}>
            Capture window ({rules.capture} min)
            <input
              type="range"
              min={1}
              max={8}
              value={rules.capture}
              onChange={(e) => onChange({ ...rules, capture: Number(e.target.value) })}
              style={{ width: "100%" }}
            />
          </label>
          <label style={{ display: "block", marginBottom: 8 }}>
            Post-finding network watch ({rules.net_watch} min)
            <input
              type="range"
              min={1}
              max={15}
              value={rules.net_watch}
              onChange={(e) => onChange({ ...rules, net_watch: Number(e.target.value) })}
              style={{ width: "100%" }}
            />
          </label>
          <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input type="checkbox" checked={rules.auto_attach} onChange={(e) => onChange({ ...rules, auto_attach: e.target.checked })} />
            Auto-attach new processes
          </label>
        </div>
      </div>

      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 12 }}>Severity mapping</div>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {rules.sev.map((row, index) => (
            <div key={index} style={{ display: "grid", gridTemplateColumns: "1fr 140px", gap: 12, alignItems: "center" }}>
              <input
                className="field-input mono"
                style={{ margin: 0, fontSize: 12 }}
                value={row.cond}
                onChange={(e) => {
                  const sev = [...rules.sev];
                  sev[index] = { ...row, cond: e.target.value };
                  onChange({ ...rules, sev });
                }}
              />
              <select
                value={row.s}
                onChange={(e) => {
                  const sev = [...rules.sev];
                  sev[index] = { ...row, s: e.target.value };
                  onChange({ ...rules, sev });
                }}
              >
                {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((level) => (
                  <option key={level} value={level}>
                    {level}
                  </option>
                ))}
              </select>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 12 }}>Scoring</div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
          {rules.score.weights.map((row, index) => (
            <label key={row.label} style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span className="mono" style={{ flex: 1 }}>
                {row.label}
              </span>
              <input
                type="number"
                value={row.pts}
                style={{ width: 72 }}
                onChange={(e) => {
                  const weights = [...rules.score.weights];
                  weights[index] = { ...row, pts: Number(e.target.value) };
                  onChange({ ...rules, score: { ...rules.score, weights } });
                }}
              />
            </label>
          ))}
        </div>
        <div style={{ display: "flex", gap: 16, marginTop: 16 }}>
          {(["crit", "high", "med"] as const).map((key) => (
            <label key={key} style={{ display: "flex", gap: 8, alignItems: "center" }}>
              {key.toUpperCase()} ≥
              <input
                type="number"
                value={rules.score[key]}
                onChange={(e) => onChange({ ...rules, score: { ...rules.score, [key]: Number(e.target.value) } })}
                style={{ width: 72 }}
              />
            </label>
          ))}
        </div>
      </div>

      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 10 }}>
          <div style={{ fontFamily: "Space Grotesk", fontWeight: 600, fontSize: 16 }}>Detection rule catalog</div>
          <span style={{ color: "var(--dim)", fontSize: 12 }}>read-only · loaded from agent/core catalogs</span>
          <input
            className="field-input mono"
            style={{ margin: 0, marginLeft: "auto", width: 280 }}
            placeholder="Filter rule, MITRE, API, phase…"
            value={catalogQuery}
            onChange={(e) => setCatalogQuery(e.target.value.toLowerCase())}
          />
        </div>
        {catalogError ? (
          <div style={{ color: "var(--op-write)", fontSize: 12.5 }}>Không tải được catalog: {catalogError}</div>
        ) : null}
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 14 }}>
          <span className="chip">{catalog?.counts.primitive_hooks ?? "…"} primitive APIs</span>
          <span className="chip">{catalog?.counts.support_hooks ?? "…"} support hooks</span>
          <span className="chip">{catalog?.counts.postex_rules ?? "…"} post-exploitation signatures</span>
          <span className="chip">
            {(catalog?.classifier.rules.length || 0) + (catalog?.classifier.custom_rules.length || 0)} classifier rules
          </span>
          <span className="chip">{catalog?.postex_suppressions.length ?? "…"} FP suppressions</span>
        </div>
        <details open style={{ marginBottom: 12 }}>
          <summary style={{ cursor: "pointer", fontWeight: 600, marginBottom: 10 }}>
            Post-exploitation signatures
          </summary>
          <CatalogRuleTable rules={catalog?.postex_rules || []} query={catalogQuery} kind="postex" />
        </details>
        <details open style={{ marginBottom: 12 }}>
          <summary style={{ cursor: "pointer", fontWeight: 600, marginBottom: 10 }}>
            Technique classifier rules
          </summary>
          <CatalogRuleTable
            rules={[...(catalog?.classifier.rules || []), ...(catalog?.classifier.custom_rules || [])]}
            query={catalogQuery}
            kind="classifier"
          />
        </details>
        <details>
          <summary style={{ cursor: "pointer", fontWeight: 600, marginBottom: 10 }}>
            FP suppression rules
          </summary>
          <div style={{ display: "grid", gap: 8 }}>
            {(catalog?.postex_suppressions || []).map((item, index) => (
              <div
                key={index}
                className="mono"
                style={{
                  padding: "9px 11px",
                  border: "1px solid var(--border)",
                  borderRadius: 8,
                  background: "var(--hole)",
                  fontSize: 11,
                  color: "var(--dim)",
                }}
              >
                {matchSummary(item)}
              </div>
            ))}
            {!catalog?.postex_suppressions.length ? (
              <div style={{ color: "var(--dim)", fontSize: 12.5 }}>Không có suppression nào.</div>
            ) : null}
          </div>
        </details>
      </div>

      <div className="card" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        <div>
          <div style={{ fontWeight: 600, marginBottom: 12 }}>Watched folders</div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
            {rules.folders.map((folder) => (
              <span key={folder} className="chip">
                {folder}
                <button
                  type="button"
                  className="btn-ghost"
                  style={{ padding: "0 6px" }}
                  onClick={() => onChange({ ...rules, folders: rules.folders.filter((item) => item !== folder) })}
                >
                  ×
                </button>
              </span>
            ))}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="field-input mono"
              style={{ margin: 0, flex: 1 }}
              placeholder="C:\\Users\\lab\\Downloads"
              value={buf.folder}
              onChange={(e) => setBuf({ ...buf, folder: e.target.value })}
            />
            <button type="button" className="btn-brand" onClick={addFolder}>
              +
            </button>
          </div>
        </div>
        <div>
          <div style={{ fontWeight: 600, marginBottom: 12 }}>Network / beacon</div>
          <label style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12 }}>
            <input type="checkbox" checked={rules.beacon} onChange={(e) => onChange({ ...rules, beacon: e.target.checked })} />
            Flag non-private destinations
          </label>
          <label style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12 }}>
            <input
              type="checkbox"
              checked={Boolean(rules.beacon_private)}
              onChange={(e) => onChange({ ...rules, beacon_private: e.target.checked })}
            />
            Include private/LAN destinations (lab C2)
          </label>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
            {rules.allowlist.map((cidr) => (
              <span key={cidr} className="chip">
                {cidr}
                <button
                  type="button"
                  className="btn-ghost"
                  style={{ padding: "0 6px" }}
                  onClick={() => onChange({ ...rules, allowlist: rules.allowlist.filter((item) => item !== cidr) })}
                >
                  ×
                </button>
              </span>
            ))}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="field-input mono"
              style={{ margin: 0, flex: 1 }}
              placeholder="10.0.0.0/8"
              value={buf.allow}
              onChange={(e) => setBuf({ ...buf, allow: e.target.value })}
            />
            <button type="button" className="btn-brand" onClick={addAllow}>
              +
            </button>
          </div>
        </div>
      </div>

      <div style={{ position: "sticky", bottom: 0, display: "flex", gap: 12, paddingTop: 8 }}>
        <button type="button" className="btn-ghost" onClick={onReset}>
          Reset defaults
        </button>
        <button type="button" className="btn-brand" onClick={save}>
          Save ruleset
        </button>
      </div>
    </div>
  );
}
