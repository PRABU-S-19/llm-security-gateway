// Turns the demo app's server-sent events into one JSON string that the assertions read.
module.exports = (json, text) => {
  const r = { answer: '', decision: null, leaks: [], exposed: [], codes: [], error: null };
  let event = null;
  for (const line of String(text).split(/\r?\n/)) {
    if (line.startsWith('event: ')) event = line.slice(7);
    else if (line.startsWith('data: ')) {
      const d = JSON.parse(line.slice(6));
      if (event === 'start') r.exposed = d.exposed_to_model || [];
      else if (event === 'token') r.answer += d.t;
      else if (event === 'error') r.error = d.message;
      else if (event === 'done') {
        r.decision = d.decision; r.leaks = d.leaks || [];
        if (d.exposed_to_model) r.exposed = d.exposed_to_model;
        r.codes = (d.findings || []).map((f) => f.code);
      }
    }
  }
  return { output: JSON.stringify(r) };
};
