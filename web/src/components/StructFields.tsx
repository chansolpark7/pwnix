// Field rows of a struct read at an address (Structs overlay, Variables): offset, name, type, value.
import type { StructField } from '../api';
import { hex } from '../fmt';
import { Badge, Val } from './common';

export function Fields({ fields, depth }: { fields: StructField[]; depth: number }) {
  return (
    <>
      {fields.map((f, k) => (
        <FieldRow key={k} f={f} depth={depth} />
      ))}
    </>
  );
}

type Elem = { index: number; value?: number | bigint | null; hex?: string; kind?: string; float?: number | string };

function Elements({ els }: { els: Elem[] }) {
  // show non-zero elements only; arrays such as tcache counts are mostly zero
  const nz = els.filter((e) => (e.value === null ? true : e.value !== undefined ? BigInt(e.value) !== 0n : !/^0*$/.test(e.hex ?? '')));
  if (!nz.length) return <span className="muted">all {els.length} zero</span>;
  return (
    <span className="chain">
      {nz.slice(0, 24).map((e) => (
        <span key={e.index} className="elem"><span className="muted">[{e.index}]</span>{e.float !== undefined ? <span className="mono">{String(e.float)}</span> : e.value === null ? <span className="missing">?</span> : e.value !== undefined ? <Val v={e.value} kind={e.kind} /> : <span className="mono">{e.hex}</span>} </span>))}
      {nz.length > 24 && <span className="muted">+{nz.length - 24} more</span>}
      <span className="muted"> ({els.length - nz.length} zero)</span>
    </span>
  );
}

function FieldRow({ f, depth }: { f: StructField; depth: number }) {
  const els = f.elements as Elem[] | undefined;
  return (
    <>
      <tr>
        <td className="mono muted num">{hex(f.offset)}</td>
        <td style={{ paddingLeft: 6 + depth * 14 }}>{f.name}</td>
        <td className="mono muted">{f.type}</td>
        <td>
          {!f.known ? <span className="missing">unknown</span>
            : els ? <Elements els={els} />
            : f.float !== undefined ? <span className="mono" title={`bits ${hex(f.value as number)}`}>{String(f.float)}</span>
            : f.value !== undefined && f.value !== null ? <Val v={f.value} kind={f.kind as string | undefined} />
            : f.hex !== undefined ? <span className="mono">{f.hex.slice(0, 48)}{f.string ? <span className="str"> "{f.string}"</span> : null}</span>
            : f.fields ? <Badge kind="muted">struct</Badge> : null}
          {f.decoded !== undefined && f.decoded !== null && <span className="muted" title={String(f.decoded_note ?? '')}> → <Val v={f.decoded as number} /> <span className="muted">(decoded)</span></span>}
          {typeof f.sym === 'string' && <span className="sym"> {f.sym}</span>}
          {typeof f.str === 'string' && <span className="str"> "{f.str}"</span>}
        </td>
      </tr>
      {f.fields && <Fields fields={f.fields} depth={depth + 1} />}
    </>
  );
}
