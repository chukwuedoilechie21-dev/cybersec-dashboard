import { useState } from "react";
import { AlertsTable, Protocols, SummaryCards, TopTalkers, TrafficChart } from "./components.jsx";

export default function App() {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function run(request) {
    setLoading(true);
    setError("");
    try {
      const response = await request();
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Something went wrong.");
      setResult(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  const loadSample = () => run(() => fetch("/api/sample"));
  const upload = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    run(() => fetch("/api/analyze", { method: "POST", body: form }));
    e.target.value = "";
  };

  return (
    <main>
      <header>
        <div>
          <h1>CyberSec Dashboard</h1>
          <p className="muted">Analyze a packet capture and flag suspicious network activity.</p>
        </div>
        <div className="actions">
          <label className="button primary">
            Upload .pcap / .pcapng
            <input type="file" accept=".pcap,.pcapng,.cap" onChange={upload} hidden />
          </label>
          <button onClick={loadSample}>Load sample data</button>
        </div>
      </header>

      {error && <p className="error">{error}</p>}
      {loading && <p className="muted">Analyzing...</p>}

      {!result && !loading && (
        <p className="empty">Upload a capture from Wireshark, or load the sample (synthetic traffic with simulated attacks) to see how it works.</p>
      )}

      {result && (
        <>
          <p className="muted source">Source: {result.source}</p>
          <SummaryCards summary={result.summary} alerts={result.alerts} />
          <TrafficChart timeline={result.timeline} bucketSeconds={result.summary.bucket_seconds} alerts={result.alerts} />
          <AlertsTable alerts={result.alerts} />
          <div className="two">
            <TopTalkers talkers={result.top_talkers} />
            <Protocols protocols={result.protocols} />
          </div>
        </>
      )}
    </main>
  );
}
