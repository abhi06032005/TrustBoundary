import { useState, type FormEvent } from 'react';
import { CheckCircle2, FileCheck2 } from 'lucide-react';
import { verifyDecisionReceipt, type DecisionReceipt } from '../services/decisionReceipt';

const inputStyle = 'block w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-300 file:mr-3 file:rounded file:border-0 file:bg-slate-800 file:px-3 file:py-1.5 file:text-slate-100 focus-visible:outline focus-visible:outline-emerald-400';

export function DecisionReceiptTab() {
  const [receiptFile, setReceiptFile] = useState<File | null>(null);
  const [keyFile, setKeyFile] = useState<File | null>(null);
  const [expectedPolicy, setExpectedPolicy] = useState('');
  const [checking, setChecking] = useState(false);
  const [verified, setVerified] = useState<DecisionReceipt | null>(null);
  const [error, setError] = useState('');

  function clearResult() {
    setVerified(null);
    setError('');
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!receiptFile || !keyFile || checking) return;

    clearResult();
    setChecking(true);
    try {
      if (receiptFile.size > 64 * 1024 || keyFile.size > 4 * 1024) {
        throw new Error('Choose a receipt under 64 KB and a public key under 4 KB.');
      }
      const [json, pem] = await Promise.all([receiptFile.text(), keyFile.text()]);
      setVerified(await verifyDecisionReceipt(json, pem, expectedPolicy.trim()));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Receipt verification failed.');
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 sm:p-6">
        <h1 className="flex items-center gap-2 text-2xl font-semibold text-white">
          <FileCheck2 className="h-6 w-6 text-emerald-400" aria-hidden="true" />
          Decision receipt verifier
        </h1>
        <p className="mt-2 max-w-2xl text-sm text-slate-400">
          Verify a v2 decision receipt using a public key you already trust. Both files stay in this browser.
        </p>

        <form className="mt-6 space-y-4" onSubmit={verify}>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-2 block text-sm font-medium" htmlFor="receipt-file">Receipt JSON</label>
              <input
                className={inputStyle}
                id="receipt-file"
                type="file"
                accept=".json,application/json"
                disabled={checking}
                onChange={(event) => {
                  clearResult();
                  setReceiptFile(event.target.files?.[0] ?? null);
                }}
              />
            </div>
            <div>
              <label className="mb-2 block text-sm font-medium" htmlFor="receipt-key">Trusted Ed25519 public key</label>
              <input
                className={inputStyle}
                id="receipt-key"
                type="file"
                accept=".pem"
                disabled={checking}
                onChange={(event) => {
                  clearResult();
                  setKeyFile(event.target.files?.[0] ?? null);
                }}
              />
            </div>
          </div>
          <div>
            <label className="mb-2 block text-sm font-medium" htmlFor="receipt-policy">
              Expected policy revision <span className="font-normal text-slate-400">(optional)</span>
            </label>
            <input
              className="block w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm focus-visible:outline focus-visible:outline-emerald-400"
              id="receipt-policy"
              type="text"
              spellCheck={false}
              autoComplete="off"
              placeholder="sha256:…"
              value={expectedPolicy}
              disabled={checking}
              onChange={(event) => {
                clearResult();
                setExpectedPolicy(event.target.value);
              }}
            />
          </div>
          <button
            type="submit"
            disabled={!receiptFile || !keyFile || checking}
            className="rounded-lg bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-300 focus-visible:outline focus-visible:outline-emerald-300 focus-visible:outline-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {checking ? 'Verifying…' : 'Verify signature'}
          </button>
          {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
        </form>
      </section>

      {verified && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 sm:p-6">
          <h2 role="status" className="flex items-center gap-2 text-lg font-semibold text-emerald-300">
            <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
            Signature verified
          </h2>
          <dl className="my-5 grid gap-4 text-sm sm:grid-cols-2">
            {[
              ['Task', verified.task_id],
              ['Task outcome', verified.completed ? 'Completed' : 'Incomplete'],
              ['Receipt ID', verified.receipt_id],
              ['Issued', new Date(verified.issued_at).toLocaleString()],
              ['Policy revision', verified.policy_revision ?? 'Unavailable in v1 receipts'],
              ['Signing key fingerprint', verified.key_id],
            ].map(([label, value]) => (
              <div key={label} className="min-w-0">
                <dt className="text-slate-400">{label}</dt>
                <dd className="mt-1 break-all font-mono text-slate-100">{value}</dd>
              </div>
            ))}
          </dl>
          {verified.steps.length === 0 ? (
            <p className="text-sm text-slate-400">This receipt contains no proposed steps.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Verified policy decisions</caption>
                <thead className="border-b border-slate-700 text-xs text-slate-400">
                  <tr>
                    <th scope="col" className="px-3 py-2">Step</th>
                    <th scope="col" className="px-3 py-2">Decision</th>
                    <th scope="col" className="px-3 py-2">Tool outcome</th>
                    <th scope="col" className="px-3 py-2">Effect recorded</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {verified.steps.map((step) => (
                    <tr key={step.index}>
                      <td className="px-3 py-2 tabular-nums text-slate-300">{step.index}</td>
                      <td className={`px-3 py-2 font-mono text-xs ${step.allowed ? 'text-emerald-300' : 'text-amber-300'}`}>
                        {step.decision_code}
                      </td>
                      <td className="px-3 py-2 text-slate-200">
                        {step.tool_succeeded === null ? 'Skipped' : step.tool_succeeded ? 'Succeeded' : 'Failed'}
                      </td>
                      <td className="px-3 py-2 text-slate-200">{step.effect_recorded ? 'Yes' : 'No'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
