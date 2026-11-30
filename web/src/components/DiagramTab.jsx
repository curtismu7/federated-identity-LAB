import { useEffect, useMemo, useState } from "react";
import PatternDiagram from "./PatternDiagram";
import { getJson } from "../api";

const NAMES = [["federated-identity-flow", "Federated Identity flow"], ["verification-steps", "Verification steps"], ["self-hosted-agent", "Self-Hosted Agent"]];

/** C1 (spec #742): the engine's hops are platform calls; each hop's request-URL host maps to the
 * diagram box that plays that role, per diagram. A hop whose host maps nowhere on the shown diagram
 * draws nothing. Verdict: the hop's own. */
const URL_BOX = {
  "federated-identity-flow": [
    [/gateway\./, "gw"],                                  // the agent gateway call
    [/console\./, "plat"],                                // the PingOne console API (the platform box)
  ],
  "self-hosted-agent": [
    [/console\./, "ctl"],                                 // the console API (the controller box)
    [/gateway\./, "pol"],                                 // the gateway call (the policy box enforces)
  ],
  "verification-steps": [],                               // the token-verification walk: no platform calls
};

export function hopBox(h, diagramName) {
  const url = typeof h?.request === "object" ? String(h.request?.url ?? "") : String(h?.request ?? "").split("\n")[0];
  for (const [re, box] of URL_BOX[diagramName] ?? []) if (re.test(url)) return box;
  return null;
}

export function hopCalls(hops, diagramName) {
  if (!Array.isArray(hops)) return [];
  return hops
    .map((h) => {
      const box = hopBox(h, diagramName);
      return box ? { box, hop: { title: h.label, fact: h.label, verdict: h.verdict ?? "ok", request: h.request, response: h.response } } : null;
    })
    .filter(Boolean);
}

// Diagrams are diagram-studio/1 data loaded by name from the server (rule 17); nothing is drawn from hand-built nodes here.
export default function DiagramTab({ vertical, resetSignal, last = null }) {
  const [pattern, setPattern] = useState(null);
  const [error, setError] = useState(null);
  const [tries, setTries] = useState(0);
  const [name, setName] = useState("federated-identity-flow");
  useEffect(() => {
    let live = true; // a late answer for a diagram or vertical the visitor has already left is dropped
    setPattern(null); setError(null); // a failure belongs to the diagram that failed: choosing another, or trying again, starts clean
    getJson(`/api/diagram?vertical=${encodeURIComponent(vertical)}&name=${name}`).then((j) => { if (live) setPattern(j); }, (e) => { if (live) setError(e.message); });
    return () => { live = false; };
  }, [vertical, name, tries]);
  // The engine's last-run hops ride on the first free arrow leaving the box that plays their role (C1).
  const withHops = useMemo(() => {
    if (!pattern) return null;
    const calls = hopCalls(last?.hops, name);
    if (!calls.length) return pattern;
    const steps = pattern.steps.map((st) => ({ ...st }));
    for (const c of calls) {
      for (const st of steps) if (st.from === c.box && !st.hop) { st.hop = c.hop; break; }
    }
    return { ...pattern, steps };
  }, [pattern, last, name]);
  return (
    <>
      <div className="seg" role="group" aria-label="Diagram">
        {NAMES.map(([id, label]) => <button key={id} type="button" aria-pressed={name === id} onClick={() => setName(id)} data-testid={`dg-${id}`}>{label}</button>)}
      </div>
      {error ? <p className="field-error" role="alert" data-testid="diagram-error">Could not load the diagram ({error}). <button type="button" onClick={() => setTries((t) => t + 1)} data-testid="diagram-retry">Try again</button></p>
        : withHops ? <PatternDiagram key={name} pattern={withHops} resetSignal={resetSignal} /> : <p className="muted">Loading...</p>}
    </>
  );
}
