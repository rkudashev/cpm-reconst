'use strict';
/* Построители диаграмм для «Протокол I-7565-CPM» (SVG, синхронно, до печати). */
const C = {
  ink:'#1E2A36', prim:'#1F4E79', soft:'#EAF1F8', soft2:'#F4F8FB', line:'#C9D5E1',
  muted:'#5B6B7B', acc:'#B3541E', accSoft:'#F7EDE6', ok:'#2E7D46', hex:'#EDF3F9', hexLn:'#B9CBDD'
};
let UID = 0;
function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

function svgText(x, y, s, cls, anchor, fillOverride){
  const lines = String(s).split('\n');
  let out = `<text x="${x}" y="${y}" class="${cls||'mlab'}"${anchor?` text-anchor="${anchor}"`:''}${fillOverride?` fill="${fillOverride}"`:''}>`;
  lines.forEach((ln, i) => {
    out += `<tspan x="${x}" dy="${i === 0 ? 0 : 13}">${esc(ln)}</tspan>`;
  });
  return out + '</text>';
}

/* ======================== ПОСЛЕДОВАТЕЛЬНОСТИ ======================== */
function SEQ(el, spec){
  const W = spec.w || 1010;
  const A = spec.actors, n = A.length;
  const L = n === 3 ? 170 : 130, R = L;
  const span = (W - L - R) / (n - 1);
  const X = {}; A.forEach((a, i) => { X[a.k] = L + i*span; });
  const uid = 'd' + (++UID);

  function mH(list){
    let h = 0;
    for (const it of list){
      if (it.t === 'msg' || it.t === 'ret') h += 29;
      else if (it.t === 'self') h += 40;
      else if (it.t === 'note') h += 20 + 12.5 * it.l.split('\n').length;
      else if (it.t === 'gap') h += (it.h || 12);
      else if (it.t === 'frame'){
        if (it.branches){
          let bh = 0;
          it.branches.forEach((br, i) => { bh += 20 + mH(br.items) + (i < it.branches.length - 1 ? 12 : 0); });
          h += 30 + bh + 12;
        } else h += 30 + mH(it.items) + 12;
      }
    }
    return h;
  }
  const bodyH = mH(spec.items);
  const H = 56 + bodyH + 14;
  const s = [];
  s.push(`<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" style="display:block;margin:0 auto">`);
  s.push(`<defs>
    <marker id="ah${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.ink}"/></marker>
    <marker id="ar${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.muted}"/></marker>
    <marker id="aa${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.acc}"/></marker>
  </defs>`);

  // шапки акторов + линии жизни
  A.forEach(a => {
    const bw = Math.min(span - 36, 300), bx = X[a.k] - bw/2;
    s.push(`<rect x="${bx}" y="6" width="${bw}" height="42" rx="7" fill="${a.fill || C.soft}" stroke="${a.stroke || C.prim}" stroke-width="1.4"/>`);
    s.push(`<text x="${X[a.k]}" y="25" text-anchor="middle" style="font-size:13px;font-weight:600" fill="${a.tc || C.prim}">${esc(a.t)}</text>`);
    if (a.sub) s.push(`<text x="${X[a.k]}" y="40" text-anchor="middle" style="font-size:9.5px" fill="${C.muted}">${esc(a.sub)}</text>`);
    s.push(`<line x1="${X[a.k]}" y1="50" x2="${X[a.k]}" y2="${H-6}" stroke="${C.line}" stroke-dasharray="4 4"/>`);
  });

  let y = 62;
  function labelMid(x1, x2, lines, yy, cls){
    const mx = (x1 + x2) / 2;
    lines.forEach((ln, i) => {
      s.push(`<text x="${mx}" y="${yy - 5 - (lines.length - 1 - i) * 12.5}" text-anchor="middle" class="halo ${cls || 'mlab'}">${esc(ln)}</text>`);
    });
  }
  function arrow(x1, x2, yy, color, marker, dashed){
    s.push(`<line x1="${x1}" y1="${yy}" x2="${x2}" y2="${yy}" stroke="${color}" stroke-width="1.5"${dashed ? ' stroke-dasharray="5 4"' : ''} marker-end="url(#${marker})"/>`);
  }
  function render(list){
    for (const it of list){
      if (it.t === 'msg' || it.t === 'ret'){
        y += 21;
        const x1 = X[it.a], x2 = X[it.b];
        const col = it.color || (it.t === 'ret' ? C.muted : C.ink);
        const mk = it.color === C.acc ? 'aa' + uid : (it.t === 'ret' ? 'ar' + uid : 'ah' + uid);
        arrow(x1, x2, y, col, mk, it.t === 'ret' || it.dash);
        labelMid(x1, x2, it.l.split('\n'), y, it.mono ? 'mlab mono' : 'mlab');
      } else if (it.t === 'self'){
        y += 15;
        const x = X[it.a];
        s.push(`<path d="M ${x} ${y} h 36 v 15 h -36" fill="none" stroke="${C.ink}" stroke-width="1.5" marker-end="url(#ah${uid})"/>`);
        const lines = it.l.split('\n');
        lines.forEach((ln, i) => s.push(`<text x="${x + 44}" y="${y + 6 + i * 12.5}" class="halo mlab">${esc(ln)}</text>`));
        y += 25;
      } else if (it.t === 'note'){
        const cols = it.over === 'all' ? A.map(a => a.k) : it.over;
        const xs = cols.map(k => X[k]);
        let x1 = Math.min.apply(null, xs) - span * 0.33, x2 = Math.max.apply(null, xs) + span * 0.33;
        x1 = Math.max(6, x1); x2 = Math.min(W - 6, x2);
        const lines = it.l.split('\n');
        const hh = 15 + lines.length * 12.5;
        y += 10;
        s.push(`<rect x="${x1}" y="${y}" width="${x2 - x1}" height="${hh}" rx="6" fill="${it.fill || C.soft2}" stroke="${it.stroke || C.line}"/>`);
        lines.forEach((ln, i) => s.push(`<text x="${(x1+x2)/2}" y="${y + 16 + i * 12.5}" text-anchor="middle" class="msub" fill="${it.tc || C.ink}">${esc(ln)}</text>`));
        y += hh;
      } else if (it.t === 'gap'){
        y += (it.h || 12);
      } else if (it.t === 'frame'){
        const ft = y + 4;
        y += 30;
        if (it.branches){
          it.branches.forEach((br, bi) => {
            s.push(`<text x="${L + 14}" y="${y - 2}" style="font-size:10.4px;font-style:italic" fill="${C.muted}">${esc(br.label)}</text>`);
            y += 8;
            render(br.items);
            if (bi < it.branches.length - 1){
              y += 6;
              s.push(`<line x1="${L}" y1="${y}" x2="${W - R}" y2="${y}" stroke="${C.line}" stroke-dasharray="6 5"/>`);
              y += 6;
            }
          });
        } else { render(it.items); }
        const bh = y + 8 - ft;
        s.push(`<rect x="${L}" y="${ft}" width="${W - L - R}" height="${bh}" rx="8" fill="none" stroke="${C.prim}" stroke-dasharray="7 5" stroke-width="1.2" opacity="0.75"/>`);
        const tabW = it.label.length * 6.1 + 18;
        s.push(`<rect x="${L}" y="${ft - 9}" width="${tabW}" height="19" rx="5" fill="${C.prim}"/>`);
        s.push(`<text x="${L + 9}" y="${ft + 4.5}" style="font-size:10.3px;font-weight:600" fill="#fff">${esc(it.label)}</text>`);
        y += 14;
      }
    }
  }
  render(spec.items);
  s.push('</svg>');
  el.innerHTML = s.join('');
}

/* ======================== СОСТОЯНИЯ / ФЛОУ ======================== */
function ST(el, spec){
  const W = spec.w, H = spec.h, uid = 's' + (++UID);
  const N = {}; spec.nodes.forEach(nd => { N[nd.id] = nd; });
  const s = [];
  s.push(`<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" style="display:block;margin:0 auto">`);
  s.push(`<defs>
    <marker id="k${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.ink}"/></marker>
    <marker id="ka${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.acc}"/></marker>
    <marker id="km${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.muted}"/></marker>
    <marker id="kg${uid}" markerWidth="9" markerHeight="8" refX="8.5" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="${C.ok}"/></marker>
  </defs>`);

  // узлы
  spec.nodes.forEach(nd => {
    if (nd.kind === 'start'){
      s.push(`<circle cx="${nd.x}" cy="${nd.y}" r="9" fill="${C.prim}"/>`);
      if (nd.title) s.push(`<text x="${nd.x}" y="${nd.y + 26}" text-anchor="middle" class="st-s">${esc(nd.title)}</text>`);
    } else if (nd.kind === 'end'){
      s.push(`<circle cx="${nd.x}" cy="${nd.y}" r="11" fill="none" stroke="${C.prim}" stroke-width="1.6"/>`);
      s.push(`<circle cx="${nd.x}" cy="${nd.y}" r="5.5" fill="${C.prim}"/>`);
    } else if (nd.kind === 'choice'){
      const cx = nd.x, cy = nd.y, r = nd.r || 26;
      s.push(`<polygon points="${cx},${cy - r} ${cx + r},${cy} ${cx},${cy + r} ${cx - r},${cy}" fill="#fff" stroke="${C.prim}" stroke-width="1.4"/>`);
      if (nd.title){
        const lines = nd.title.split('\n');
        lines.forEach((ln, i) => s.push(`<text x="${cx}" y="${cy + 4 + (i - (lines.length - 1) / 2) * 12}" text-anchor="middle" style="font-size:10.5px" fill="${C.ink}">${esc(ln)}</text>`));
      }
    } else if (nd.kind === 'note'){
      s.push(`<rect x="${nd.x}" y="${nd.y}" width="${nd.w}" height="${nd.h}" rx="8" fill="${nd.fill || C.accSoft}" stroke="${nd.stroke || C.acc}" stroke-dasharray="6 4" stroke-width="1.2"/>`);
      const lines = (nd.title||'').split('\n');
      lines.forEach((ln, i) => s.push(`<text x="${nd.x + nd.w/2}" y="${nd.y + 20 + i * 13}" text-anchor="middle" style="font-size:11px;font-weight:600" fill="${C.acc}">${esc(ln)}</text>`));
      if (nd.sub){
        const sl = nd.sub.split('\n');
        sl.forEach((ln, i) => s.push(`<text x="${nd.x + nd.w/2}" y="${nd.y + 20 + lines.length * 13 + 2 + i * 12.5}" text-anchor="middle" style="font-size:10.4px" fill="${C.ink}">${esc(ln)}</text>`));
      }
    } else {
      s.push(`<rect x="${nd.x}" y="${nd.y}" width="${nd.w}" height="${nd.h}" rx="9" fill="${nd.fill || C.soft}" stroke="${nd.stroke || C.prim}" stroke-width="1.5"/>`);
      const tl = (nd.title||'').split('\n');
      const hasSub = !!nd.sub;
      const ty0 = nd.y + nd.h/2 + 4 - (hasSub ? 6 : (tl.length - 1) * 6);
      tl.forEach((ln, i) => s.push(`<text x="${nd.x + nd.w/2}" y="${ty0 + i * 14}" text-anchor="middle" class="st-t">${esc(ln)}</text>`));
      if (nd.sub){
        const sl = nd.sub.split('\n');
        sl.forEach((ln, i) => s.push(`<text x="${nd.x + nd.w/2}" y="${ty0 + tl.length * 14 + 1 + i * 12}" text-anchor="middle" class="st-s">${esc(ln)}</text>`));
      }
    }
  });

  function anchor(nd, side, off){
    off = off || 0;
    if (nd.kind === 'start' || nd.kind === 'end'){
      const r = nd.kind === 'start' ? 10 : 12;
      return { n:[nd.x, nd.y - r], s:[nd.x, nd.y + r], e:[nd.x + r, nd.y], w:[nd.x - r, nd.y] }[side];
    }
    if (nd.kind === 'choice'){
      const r = nd.r || 26;
      return { n:[nd.x, nd.y - r], s:[nd.x, nd.y + r], e:[nd.x + r, nd.y], w:[nd.x - r, nd.y] }[side];
    }
    switch (side){
      case 'n': return [nd.x + nd.w/2 + off, nd.y];
      case 's': return [nd.x + nd.w/2 + off, nd.y + nd.h];
      case 'e': return [nd.x + nd.w, nd.y + nd.h/2 + off];
      case 'w': return [nd.x, nd.y + nd.h/2 + off];
    }
  }
  (spec.edges || []).forEach(ed => {
    const a = anchor(N[ed.from], ed.fp || 'e', ed.fo), b = anchor(N[ed.to], ed.tp || 'w', ed.toff);
    const pts = [a].concat(ed.pts || [b]);
    if (ed.pts) pts.push(b);
    const col = ed.color || C.ink;
    const mk = ed.color === C.acc ? 'ka' + uid : (ed.color === C.ok ? 'kg' + uid : (ed.color === C.muted ? 'km' + uid : 'k' + uid));
    const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0] + ',' + p[1]).join(' ');
    s.push(`<path d="${d}" fill="none" stroke="${col}" stroke-width="1.5"${ed.dash ? ' stroke-dasharray="5 4"' : ''} marker-end="url(#${mk})"/>`);
    if (ed.label){
      const lines = ed.label.split('\n');
      let lp = ed.lp;
      if (!lp){
        const i1 = Math.max(0, Math.floor(pts.length / 2) - 1);
        const p1 = pts[i1], p2 = pts[i1 + 1] || pts[pts.length - 1];
        lp = [(p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2 - 6];
      }
      lines.forEach((ln, i) => {
        s.push(`<text x="${lp[0]}" y="${lp[1] + i * 12.5}" text-anchor="${ed.anch || 'middle'}" class="halo st-lbl${ed.acc ? ' acc' : ''}">${esc(ln)}</text>`);
      });
    }
  });
  s.push('</svg>');
  el.innerHTML = s.join('');
}

/* ======================== БАЙТОВЫЕ РАСКЛАДКИ ======================== */
function CELLS(el, spec){
  const W = spec.w || 1010;
  const RH = spec.rh || 46, RG = spec.rg || 13;
  const s = [];
  let y = 0;
  spec.rows.forEach(row => {
    const hh = RH;
    let x = (spec.left !== undefined) ? spec.left : 40;
    row.cells.forEach(cl => {
      const fill = cl.fill === 'acc' ? C.accSoft : (cl.fill === 'dim' ? '#EEF1F4' : (cl.fill === 'ok' ? '#E8F3EC' : C.hex));
      const ln = cl.fill === 'acc' ? '#D9A88C' : (cl.fill === 'dim' ? '#D4DAE0' : (cl.fill === 'ok' ? '#9CC7AB' : C.hexLn));
      s.push(`<rect x="${x}" y="${y}" width="${cl.w}" height="${hh}" fill="${fill}" stroke="${ln}" stroke-width="1.2"/>`);
      if (cl.top !== undefined && cl.top !== null)
        s.push(`<text x="${x + cl.w/2}" y="${y + 19}" text-anchor="middle" class="mono" style="font-size:13px;font-weight:700" fill="${C.ink}">${esc(cl.top)}</text>`);
      if (cl.label)
        s.push(`<text x="${x + cl.w/2}" y="${y + 36}" text-anchor="middle" style="font-size:10.2px" fill="${cl.lc || C.muted}">${esc(cl.label)}</text>`);
      x += cl.w;
    });
    if (row.note)
      s.push(`<text x="${x + 14}" y="${y + Math.min(28, RH/2 + 8)}" class="msub" fill="${C.ink}">${esc(row.note)}</text>`);
    y += hh + RG;
  });
  s.push(`<rect x="0" y="0" width="0" height="0" fill="none"/>`);
  const out = `<svg width="${W}" height="${y}" viewBox="0 0 ${W} ${y}" style="display:block;margin:0 auto">${s.join('')}</svg>`;
  el.innerHTML = out;
}

/* ======================== КОЛОНТИТУЛЫ ======================== */
function decorate(){
  const pages = document.querySelectorAll('.page');
  const total = pages.length; let i = 0;
  pages.forEach(pg => {
    i++;
    if (pg.dataset.cover !== undefined) return;
    const head = document.createElement('div'); head.className = 'phead';
    head.innerHTML = '<span class="l">Протокол I-7565-CPM · I7565CPM.dll 2.0.4.0</span><span class="r">' + (pg.dataset.sec || '') + '</span>';
    const foot = document.createElement('div'); foot.className = 'pfoot';
    foot.innerHTML = '<span>спецификация по результатам реверс-инжиниринга · сверена с оригиналом дифференциально</span><span>стр. ' + i + ' из ' + total + '</span>';
    pg.appendChild(head); pg.appendChild(foot);
  });
}
