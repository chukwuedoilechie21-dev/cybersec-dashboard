import { formatBytes, formatOffset } from "./format.js";

export function SummaryCards({ summary, alerts }) {
  const high = alerts.filter((a) => a.severity === "high").length;
  const cards = [
    ["Packets", summary.packets.toLocaleString()],
    ["Data", formatBytes(summary.bytes)],
    ["Duration", formatOffset(summary.duration)],
    ["Alerts", `${alerts.length}${high ? ` (${high} high)` : ""}`],
  ];
  return (
    <section className="cards">
      {cards.map(([label, value]) => (
        <div className="stat" key={label}><span>{label}</span><strong>{value}</strong></div>
      ))}
    </section>
  );
}

// A simple bar chart drawn with SVG, so no charting library is needed.
export function TrafficChart({ timeline, bucketSeconds, alerts }) {
  const width = 760, height = 160, pad = 4;
  const max = Math.max(1, ...timeline.map((b) => b.packets));
  const barWidth = width / timeline.length;
  const alertSlots = new Set(alerts.map((a) => Math.floor(a.time / bucketSeconds)));
  return (
    <section className="panel">
      <h2>Traffic over time <small>(packets per {bucketSeconds}s; red = an alert starts here)</small></h2>
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Packets per time bucket">
        {timeline.map((b, i) => {
          const h = (b.packets / max) * (height - pad * 2);
          return (
            <rect key={i} x={i * barWidth + 0.5} y={height - pad - h} width={Math.max(1, barWidth - 1)} height={h}
              className={alertSlots.has(i) ? "bar alert" : "bar"}>
              <title>{`${formatOffset(b.offset)}: ${b.packets} packets, ${formatBytes(b.bytes)}`}</title>
            </rect>
          );
        })}
      </svg>
    </section>
  );
}

export function AlertsTable({ alerts }) {
  return (
    <section className="panel">
      <h2>Alerts</h2>
      {alerts.length === 0 ? <p className="muted">No suspicious activity detected.</p> : (
        <table>
          <thead><tr><th>Severity</th><th>Type</th><th>Source</th><th>Target</th><th>At</th><th>Details</th></tr></thead>
          <tbody>
            {alerts.map((a, i) => (
              <tr key={i}>
                <td><span className={`badge ${a.severity}`}>{a.severity}</span></td>
                <td>{a.type}</td><td>{a.source}</td><td>{a.target}</td>
                <td>{formatOffset(a.time)}</td><td>{a.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function TopTalkers({ talkers }) {
  const max = Math.max(1, ...talkers.map((t) => t.bytes));
  return (
    <section className="panel">
      <h2>Top senders</h2>
      {talkers.map((t) => (
        <div className="row" key={t.address}>
          <span className="addr">{t.address}</span>
          <div className="meter"><div style={{ width: `${(t.bytes / max) * 100}%` }} /></div>
          <span className="num">{formatBytes(t.bytes)}</span>
        </div>
      ))}
    </section>
  );
}

export function Protocols({ protocols }) {
  const total = protocols.reduce((s, p) => s + p.packets, 0) || 1;
  return (
    <section className="panel">
      <h2>Protocols</h2>
      {protocols.map((p) => (
        <div className="row" key={p.name}>
          <span className="addr">{p.name}</span>
          <div className="meter"><div style={{ width: `${(p.packets / total) * 100}%` }} /></div>
          <span className="num">{((p.packets / total) * 100).toFixed(1)}%</span>
        </div>
      ))}
    </section>
  );
}
