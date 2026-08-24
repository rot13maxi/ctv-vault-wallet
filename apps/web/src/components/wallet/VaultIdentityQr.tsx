// Task 030: the vault identity QR disclosure on `/savings/:vaultId`. Encodes
// only the compact "registration/identity" payload DESIGN.md §22.2 names --
// never the full manifest (measured ~19.7KB, far past any QR code's ~2,953
// byte maximum) and never a substitute for the full recovery kit export.

import { useMemo, useState } from 'react';
import qrcode from 'qrcode-generator';
import { Button } from '../ui/basics';
import { buildVaultIdentityPayload, vaultIdentityPayloadJson } from '../../state/vaultIdentityQr';
import type { ManifestRow } from '../../db/types';

function QrMatrix({ payloadJson }: { payloadJson: string }) {
  const cellSize = 6;
  const margin = 2;
  const { cells, size } = useMemo(() => {
    const qr = qrcode(0, 'M');
    qr.addData(payloadJson);
    qr.make();
    const count = qr.getModuleCount();
    const out: Array<{ x: number; y: number }> = [];
    for (let row = 0; row < count; row++) {
      for (let col = 0; col < count; col++) {
        if (qr.isDark(row, col)) out.push({ x: col, y: row });
      }
    }
    return { cells: out, size: count };
  }, [payloadJson]);
  const pixels = (size + margin * 2) * cellSize;
  return (
    <svg
      role="img"
      aria-label="Vault identity QR code"
      width={pixels}
      height={pixels}
      viewBox={`0 0 ${pixels} ${pixels}`}
    >
      <rect x={0} y={0} width={pixels} height={pixels} className="qr-light" />
      {cells.map((c) => (
        <rect
          key={`${c.x}-${c.y}`}
          x={(c.x + margin) * cellSize}
          y={(c.y + margin) * cellSize}
          width={cellSize}
          height={cellSize}
          className="qr-dark"
        />
      ))}
    </svg>
  );
}

export function VaultIdentityQr({ manifest }: { manifest: ManifestRow }) {
  const [shown, setShown] = useState(false);
  const payloadJson = useMemo(() => vaultIdentityPayloadJson(manifest), [manifest]);
  const payload = useMemo(() => buildVaultIdentityPayload(manifest), [manifest]);

  return (
    <section className="inset-panel">
      <h3>Vault identity</h3>
      <Button variant="secondary" onClick={() => setShown((s) => !s)}>
        {shown ? 'Hide vault identity QR' : 'Show vault identity QR'}
      </Button>
      {shown ? (
        <div className="vault-identity-qr">
          <QrMatrix payloadJson={payloadJson} />
          <p className="field-hint">
            This identifies and cross-verifies this vault only. It does not
            contain the contract graph, scripts, or watched outpoints — keep
            using Settings &rarr; Recovery to export the full kit needed to
            actually recover funds.
          </p>
          <dl className="authority-list technical">
            <div>
              <dt>Vault ID</dt>
              <dd data-testid="identity-vault-id">{payload.vaultId}</dd>
            </div>
            <div>
              <dt>Policy ID</dt>
              <dd data-testid="identity-policy-id">{payload.policyId}</dd>
            </div>
            <div>
              <dt>Manifest hash</dt>
              <dd data-testid="identity-manifest-hash">{payload.manifestHash}</dd>
            </div>
            <div>
              <dt>Network</dt>
              <dd data-testid="identity-network">{payload.network}</dd>
            </div>
            <div>
              <dt>Birthday height</dt>
              <dd data-testid="identity-birthday-height">
                {payload.birthdayHeight === null ? '—' : payload.birthdayHeight}
              </dd>
            </div>
            <div>
              <dt>Label</dt>
              <dd data-testid="identity-label">{payload.label}</dd>
            </div>
          </dl>
        </div>
      ) : null}
    </section>
  );
}
