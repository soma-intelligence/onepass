// Cleon wireless transfer, the page (OP-18). Reads the frame from the
// fragment, drops the fragment from the address bar at once, decrypts in
// this browser and shows the items. No network call (CSP connect-src
// 'none'), no storage, text only (never innerHTML).

import { openFrame } from './transfer-core.mjs';

const STRINGS = {
  fr: {
    title: 'Transfert Cleon',
    empty: 'Scanne un QR code de transfert affiché par l’app Cleon.',
    bad: 'Ce code est illisible ou abîmé. Scanne-le à nouveau.',
    expired: 'Ce code a plus de 10 minutes. Demande un nouveau code si ce n’est pas toi qui l’as affiché.',
    part: (i, n) => `Partie ${i} sur ${n}. Scanne les autres codes pour le reste.`,
    show: 'Afficher',
    hide: 'Masquer',
    copy: 'Copier',
    copied: 'Copié',
    notes: 'Notes',
    close: 'Ferme cet onglet quand tu as fini : rien n’est gardé sur cet appareil.',
  },
  en: {
    title: 'Cleon transfer',
    empty: 'Scan a transfer QR code shown by the Cleon app.',
    bad: 'This code is unreadable or damaged. Scan it again.',
    expired: 'This code is more than 10 minutes old. Ask for a new one if you did not show it yourself.',
    part: (i, n) => `Part ${i} of ${n}. Scan the other codes for the rest.`,
    show: 'Show',
    hide: 'Hide',
    copy: 'Copy',
    copied: 'Copied',
    notes: 'Notes',
    close: 'Close this tab when you are done: nothing is kept on this device.',
  },
  es: {
    title: 'Transferencia Cleon',
    empty: 'Escanea un código QR de transferencia que muestre la app Cleon.',
    bad: 'Este código no se puede leer o está dañado. Escanéalo de nuevo.',
    expired: 'Este código tiene más de 10 minutos. Pide uno nuevo si no lo mostraste tú.',
    part: (i, n) => `Parte ${i} de ${n}. Escanea los otros códigos para el resto.`,
    show: 'Mostrar',
    hide: 'Ocultar',
    copy: 'Copiar',
    copied: 'Copiado',
    notes: 'Notas',
    close: 'Cierra esta pestaña cuando termines: nada se guarda en este dispositivo.',
  },
  it: {
    title: 'Trasferimento Cleon',
    empty: 'Scansiona un codice QR di trasferimento mostrato dall’app Cleon.',
    bad: 'Questo codice è illeggibile o danneggiato. Scansionalo di nuovo.',
    expired: 'Questo codice ha più di 10 minuti. Chiedine uno nuovo se non l’hai mostrato tu.',
    part: (i, n) => `Parte ${i} di ${n}. Scansiona gli altri codici per il resto.`,
    show: 'Mostra',
    hide: 'Nascondi',
    copy: 'Copia',
    copied: 'Copiato',
    notes: 'Note',
    close: 'Chiudi questa scheda quando hai finito: niente resta su questo dispositivo.',
  },
};

function pickStrings() {
  for (const lang of navigator.languages || [navigator.language || 'en']) {
    const short = String(lang).slice(0, 2).toLowerCase();
    if (STRINGS[short]) return STRINGS[short];
  }
  return STRINGS.en;
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

function copyButton(s, value) {
  const b = el('button', 'action', s.copy);
  b.type = 'button';
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(value);
      b.textContent = s.copied;
      setTimeout(() => (b.textContent = s.copy), 1500);
    } catch {
      /* clipboard refused: the value stays readable on screen */
    }
  });
  return b;
}

function fieldRow(s, field) {
  const row = el('div', 'field');
  row.append(el('div', 'label', field.l));
  const value = el('div', 'value', field.c ? '••••••••' : field.v);
  row.append(value);
  const actions = el('div', 'actions');
  if (field.c) {
    const toggle = el('button', 'action', s.show);
    toggle.type = 'button';
    let shown = false;
    toggle.addEventListener('click', () => {
      shown = !shown;
      value.textContent = shown ? field.v : '••••••••';
      toggle.textContent = shown ? s.hide : s.show;
    });
    actions.append(toggle);
  }
  actions.append(copyButton(s, field.v));
  row.append(actions);
  return row;
}

function render(main, s, frame, now) {
  if (frame.count > 1) main.append(el('p', 'notice', s.part(frame.index, frame.count)));
  if (now > frame.expiresAt) main.append(el('p', 'warning', s.expired));
  for (const item of frame.items) {
    const card = el('section', 'item');
    card.append(el('h2', null, item.t));
    for (const url of item.u) card.append(fieldRow(s, { l: 'URL', v: url, c: false }));
    for (const field of item.f) card.append(fieldRow(s, field));
    if (item.n) {
      card.append(el('div', 'label', s.notes));
      card.append(el('pre', 'notes', item.n));
    }
    main.append(card);
  }
  main.append(el('p', 'notice', s.close));
}

async function start() {
  const s = pickStrings();
  document.title = s.title;
  document.querySelector('h1').textContent = s.title;
  const main = document.querySelector('main');
  const hash = location.hash.slice(1);
  // The fragment leaves the address bar before anything else runs.
  if (hash) history.replaceState(null, '', location.pathname);
  if (!hash) {
    main.append(el('p', 'notice', s.empty));
    return;
  }
  try {
    const frame = await openFrame(hash);
    render(main, s, frame, Math.floor(Date.now() / 1000));
  } catch {
    main.append(el('p', 'warning', s.bad));
  }
}

start();
