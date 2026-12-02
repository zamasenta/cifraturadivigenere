(() => {
  "use strict";

  // =========================================================================
  // Constants & Configuration
  // =========================================================================
  const ALPHABETS = {
    "26": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "21": "ABCDEFGHILMNOPQRSTUVZ",
  };

  const EXAMPLES = [
    {
      mode: "encrypt",
      key: "VERME",
      message: "INCONTRIAMOCI AL TRAMONTO",
    },
    {
      mode: "encrypt",
      key: "LEONARDO",
      message: "LA CRITTOGRAFIA PROTEGGE I SEGRETI",
    },
    {
      mode: "decrypt",
      key: "SEGRETO",
      message: "SXZRGVC SPR RPUO",
    },
    {
      mode: "encrypt",
      key: "CHIAVE",
      message: "Messaggio riservato: appuntamento alle 21:00!",
    },
  ];

  const RANDOM_KEY_POOL = [
    "SEGRETO",
    "VIGENERE",
    "ENIGMA",
    "CIFRARIO",
    "STELLA",
    "BUSSETO",
    "ORIZZONTE",
    "LABIRINTO",
    "CODICE",
    "ALFABETO",
    "CRITTO",
    "FIRENZE",
  ];

  const MAX_VISIBLE_TILES = 250;
  const ANIMATION_INTERVAL_MS = 850;

  // =========================================================================
  // Application State
  // =========================================================================
  const state = {
    mode: "encrypt", // 'encrypt' | 'decrypt'
    alphabetKey: "26",
    alphabet: ALPHABETS["26"],
    preserveNonAlpha: true,
    preserveCase: false,
    groupByFive: true,

    steps: [],          // All character entries (cipherable + passthrough)
    cipherSteps: [],    // References to only cipherable entries
    selectedCipherIdx: 0,
    exampleIndex: 0,

    // Playback animation
    isPlaying: false,
    timerId: null,

    // Table DOM cache for O(N) highlight updates
    tableCache: {
      colHeaders: [],
      rowHeaders: [],
      cells: [], // [row][col]
      activeNodes: [],
    },
    manualInspect: null, // { row, col } when user hovers/clicks table
  };

  // =========================================================================
  // DOM Elements
  // =========================================================================
  const el = {
    html: document.documentElement,
    themeToggleBtn: document.getElementById("themeToggleBtn"),
    themeToggleLabel: document.getElementById("themeToggleLabel"),
    loadExampleBtn: document.getElementById("loadExampleBtn"),

    modeEncryptBtn: document.getElementById("modeEncryptBtn"),
    modeDecryptBtn: document.getElementById("modeDecryptBtn"),
    keyInput: document.getElementById("keyInput"),
    randomKeyBtn: document.getElementById("randomKeyBtn"),
    normalizedKeyBadge: document.getElementById("normalizedKeyBadge"),

    alphabetSelect: document.getElementById("alphabetSelect"),
    preserveNonAlpha: document.getElementById("preserveNonAlpha"),
    preserveCase: document.getElementById("preserveCase"),
    groupFiveWrap: document.getElementById("groupFiveWrap"),
    groupByFive: document.getElementById("groupByFive"),

    inputLabel: document.getElementById("inputLabel"),
    outputLabel: document.getElementById("outputLabel"),
    inputStats: document.getElementById("inputStats"),
    messageInput: document.getElementById("messageInput"),
    messageOutput: document.getElementById("messageOutput"),
    clearBtn: document.getElementById("clearBtn"),
    swapBtn: document.getElementById("swapBtn"),
    copyBtn: document.getElementById("copyBtn"),
    copyBtnLabel: document.getElementById("copyBtnLabel"),
    downloadBtn: document.getElementById("downloadBtn"),

    prevStepBtn: document.getElementById("prevStepBtn"),
    playPauseBtn: document.getElementById("playPauseBtn"),
    playPauseIcon: document.getElementById("playPauseIcon"),
    playPauseLabel: document.getElementById("playPauseLabel"),
    nextStepBtn: document.getElementById("nextStepBtn"),
    stepCounter: document.getElementById("stepCounter"),
    formulaBanner: document.getElementById("formulaBanner"),
    legendInputDot: document.getElementById("legendInputDot"),
    legendOutputDot: document.getElementById("legendOutputDot"),
    legendInputText: document.getElementById("legendInputText"),
    legendOutputText: document.getElementById("legendOutputText"),
    alignmentStrip: document.getElementById("alignmentStrip"),

    tableSection: document.getElementById("tableSection"),
    tableHeading: document.getElementById("tableHeading"),
    tableModeBadge: document.getElementById("tableModeBadge"),
    tableInstruction: document.getElementById("tableInstruction"),
    vigenereTable: document.getElementById("vigenereTable"),
    inspKey: document.getElementById("inspKey"),
    inspColChip: document.getElementById("inspColChip"),
    inspColLabel: document.getElementById("inspColLabel"),
    inspCol: document.getElementById("inspCol"),
    inspResChip: document.getElementById("inspResChip"),
    inspResLabel: document.getElementById("inspResLabel"),
    inspRes: document.getElementById("inspRes"),
    resetHighlightBtn: document.getElementById("resetHighlightBtn"),
  };

  // =========================================================================
  // Cipher Core Utilities
  // =========================================================================

  /**
   * Removes diacritics (e.g. à -> a, È -> E) and returns base character.
   */
  function stripDiacritics(str) {
    return str.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  }

  /**
   * Normalizes the key keeping only characters present in the active alphabet.
   */
  function normalizeKey(rawKey, alphabet) {
    const clean = stripDiacritics(rawKey).toUpperCase();
    let result = "";
    for (const ch of clean) {
      if (alphabet.includes(ch)) {
        result += ch;
      }
    }
    return result;
  }

  /**
   * Transforms message using the Vigenère cipher and returns output + step metadata.
   */
  function computeVigenere(rawMessage, rawKey, options) {
    const { mode, alphabet, preserveNonAlpha, preserveCase, groupByFive } = options;
    const N = alphabet.length;
    const normalizedKey = normalizeKey(rawKey, alphabet);

    if (!normalizedKey) {
      return {
        normalizedKey: "",
        output: "",
        steps: [],
        cipherSteps: [],
      };
    }

    const steps = [];
    const cipherSteps = [];
    let outputChars = [];
    let keyCursor = 0;

    // Iterate over Unicode characters safely
    for (const originalChar of rawMessage) {
      const baseChar = stripDiacritics(originalChar);
      const upperChar = baseChar.toUpperCase();
      const isLower = originalChar !== originalChar.toUpperCase() && originalChar === originalChar.toLowerCase();
      const inputIdx = alphabet.indexOf(upperChar);

      if (inputIdx !== -1) {
        const keyChar = normalizedKey[keyCursor % normalizedKey.length];
        const keyIdx = alphabet.indexOf(keyChar);
        let plainIdx, cipherIdx, outputUpper;

        if (mode === "encrypt") {
          plainIdx = inputIdx;
          cipherIdx = (plainIdx + keyIdx) % N;
          outputUpper = alphabet[cipherIdx];
        } else {
          cipherIdx = inputIdx;
          plainIdx = (cipherIdx - keyIdx + N) % N;
          outputUpper = alphabet[plainIdx];
        }

        const displayOutput = preserveCase && isLower ? outputUpper.toLowerCase() : outputUpper;
        const displayInput = preserveCase && isLower ? upperChar.toLowerCase() : upperChar;

        const stepObj = {
          type: "cipher",
          cipherOrder: cipherSteps.length,
          inputChar: upperChar,
          displayInput,
          keyChar,
          outputChar: outputUpper,
          displayOutput,
          plainIdx,
          keyIdx,
          cipherIdx,
          alphabetLen: N,
        };

        steps.push(stepObj);
        cipherSteps.push(stepObj);
        outputChars.push(displayOutput);
        keyCursor += 1;
      } else if (preserveNonAlpha) {
        steps.push({
          type: "passthrough",
          char: originalChar,
        });
        outputChars.push(originalChar);
      }
    }

    let finalOutput = outputChars.join("");
    if (!preserveNonAlpha && groupByFive && finalOutput.length > 0) {
      finalOutput = finalOutput.replace(/(.{5})(?=.)/g, "$1 ");
    }

    return {
      normalizedKey,
      output: finalOutput,
      steps,
      cipherSteps,
    };
  }

  // =========================================================================
  // Tabula Recta / Inverse Decryption Table Rendering & Fast Highlighting
  // =========================================================================

  function buildVigenereTable(animate = false) {
    const alpha = state.alphabet;
    const N = alpha.length;
    const isDecrypt = state.mode === "decrypt";
    const table = el.vigenereTable;

    el.tableSection.classList.toggle("is-decrypt", isDecrypt);
    table.classList.toggle("is-decrypt", isDecrypt);
    table.setAttribute(
      "aria-label",
      isDecrypt
        ? "Tabella di Vigenère inversa per la decifratura"
        : "Tabella di Vigenère per la cifratura"
    );

    if (animate) {
      table.classList.remove("is-switching");
      void table.offsetWidth;
      table.classList.add("is-switching");
    }

    table.innerHTML = "";

    const colHeaders = [];
    const rowHeaders = [];
    const cells = [];

    // Header Row (Plaintext Columns in Encrypt mode, Ciphertext Columns in Decrypt mode)
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");

    const corner = document.createElement("th");
    corner.className = "corner-cell";
    corner.textContent = isDecrypt ? "K\\C" : "K\\P";
    corner.title = isDecrypt
      ? "Righe: Chiave (K) · Colonne: Cifrato (C)"
      : "Righe: Chiave (K) · Colonne: Chiaro (P)";
    headRow.appendChild(corner);

    for (let c = 0; c < N; c++) {
      const th = document.createElement("th");
      th.scope = "col";
      th.className = "col-header";
      th.textContent = alpha[c];
      th.dataset.col = String(c);
      headRow.appendChild(th);
      colHeaders.push(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    // Body Rows (Key Rows)
    const tbody = document.createElement("tbody");
    for (let r = 0; r < N; r++) {
      const tr = document.createElement("tr");
      const rowCells = [];

      const rowTh = document.createElement("th");
      rowTh.scope = "row";
      rowTh.className = "row-header";
      rowTh.textContent = alpha[r];
      rowTh.dataset.row = String(r);
      tr.appendChild(rowTh);
      rowHeaders.push(rowTh);

      for (let c = 0; c < N; c++) {
        const td = document.createElement("td");
        const resIdx = isDecrypt ? (c - r + N) % N : (c + r) % N;
        const resChar = alpha[resIdx];
        td.textContent = resChar;
        td.dataset.row = String(r);
        td.dataset.col = String(c);
        td.title = isDecrypt
          ? `Chiave ${alpha[r]} × Cifrato ${alpha[c]} → Chiaro ${resChar}`
          : `Chiave ${alpha[r]} × Chiaro ${alpha[c]} → Cifrato ${resChar}`;
        tr.appendChild(td);
        rowCells.push(td);
      }

      cells.push(rowCells);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);

    state.tableCache = {
      colHeaders,
      rowHeaders,
      cells,
      activeNodes: [],
    };
  }

  function getStepTableCoords(step) {
    return {
      row: step.keyIdx,
      col: state.mode === "decrypt" ? step.cipherIdx : step.plainIdx,
    };
  }

  function clearTableHighlight() {
    for (const node of state.tableCache.activeNodes) {
      node.classList.remove(
        "hl-row",
        "hl-col",
        "hl-row-header",
        "hl-col-header",
        "hl-intersection"
      );
    }
    state.tableCache.activeNodes = [];
  }

  /**
   * Highlights row `rowIdx` (Key), column `colIdx` (Plaintext in Encrypt / Ciphertext in Decrypt),
   * and their intersection cell.
   */
  function highlightTableCoords(rowIdx, colIdx) {
    clearTableHighlight();

    const alpha = state.alphabet;
    const N = alpha.length;
    const isDecrypt = state.mode === "decrypt";

    if (
      rowIdx == null ||
      colIdx == null ||
      rowIdx < 0 ||
      colIdx < 0 ||
      rowIdx >= N ||
      colIdx >= N
    ) {
      el.inspKey.textContent = "—";
      el.inspCol.textContent = "—";
      el.inspRes.textContent = "—";
      return;
    }

    const { colHeaders, rowHeaders, cells, activeNodes } = state.tableCache;

    // Highlight headers
    const rHead = rowHeaders[rowIdx];
    const cHead = colHeaders[colIdx];
    if (rHead) {
      rHead.classList.add("hl-row-header");
      activeNodes.push(rHead);
    }
    if (cHead) {
      cHead.classList.add("hl-col-header");
      activeNodes.push(cHead);
    }

    // Highlight row cells
    for (let c = 0; c < N; c++) {
      if (c === colIdx) continue;
      const cell = cells[rowIdx][c];
      cell.classList.add("hl-row");
      activeNodes.push(cell);
    }

    // Highlight column cells
    for (let r = 0; r < N; r++) {
      if (r === rowIdx) continue;
      const cell = cells[r][colIdx];
      cell.classList.add("hl-col");
      activeNodes.push(cell);
    }

    // Highlight intersection
    const target = cells[rowIdx][colIdx];
    target.classList.add("hl-intersection");
    activeNodes.push(target);

    // Update live inspector pill
    const keyChar = alpha[rowIdx];
    const colChar = alpha[colIdx];
    const resIdx = isDecrypt ? (colIdx - rowIdx + N) % N : (colIdx + rowIdx) % N;
    const resChar = alpha[resIdx];

    el.inspKey.textContent = `${keyChar} (${rowIdx})`;
    el.inspCol.textContent = `${colChar} (${colIdx})`;
    el.inspRes.textContent = `${resChar} (${resIdx})`;
  }

  // =========================================================================
  // UI Rendering (Formula Banner, Step Tiles, Labels)
  // =========================================================================

  function updateModeLabels() {
    const isEncrypt = state.mode === "encrypt";
    const N = state.alphabet.length;

    el.modeEncryptBtn.classList.toggle("is-active", isEncrypt);
    el.modeEncryptBtn.setAttribute("aria-selected", String(isEncrypt));
    el.modeDecryptBtn.classList.toggle("is-active", !isEncrypt);
    el.modeDecryptBtn.setAttribute("aria-selected", String(!isEncrypt));

    el.inputLabel.textContent = isEncrypt ? "Messaggio in chiaro" : "Messaggio cifrato";
    el.outputLabel.textContent = isEncrypt ? "Messaggio cifrato" : "Messaggio decifrato";
    el.messageInput.placeholder = isEncrypt
      ? "Scrivi qui il testo da cifrare..."
      : "Incolla qui il testo cifrato da decifrare...";

    el.legendInputDot.className = `dot ${isEncrypt ? "dot-plain" : "dot-cipher"}`;
    el.legendOutputDot.className = `dot ${isEncrypt ? "dot-cipher" : "dot-plain"}`;
    el.legendInputText.textContent = isEncrypt ? "Chiaro (Colonna)" : "Cifrato (Colonna)";
    el.legendOutputText.textContent = isEncrypt ? "Cifrato (Intersezione)" : "Chiaro (Intersezione)";

    el.tableHeading.innerHTML = isEncrypt
      ? "Tabella di Vigenère — Cifratura (<em>Tabula Recta</em>)"
      : "Tabella di Vigenère — Decifratura (<em>Tabella Inversa</em>)";
    el.tableModeBadge.textContent = isEncrypt
      ? `C = (P + K) mod ${N}`
      : `P = (C − K + ${N}) mod ${N}`;

    el.tableInstruction.innerHTML = isEncrypt
      ? "Cerca la lettera della <strong>Chiave</strong> lungo la prima colonna (riga) e la lettera del <strong>Messaggio in chiaro</strong> lungo l'intestazione in alto (colonna): l'incrocio è la lettera cifrata."
      : "Tabella inversa attiva: cerca la lettera della <strong>Chiave</strong> lungo la prima colonna (riga) e la lettera del <strong>Messaggio cifrato</strong> lungo l'intestazione in alto (colonna): l'incrocio restituisce direttamente la lettera decifrata.";

    el.inspColChip.className = `inspector-chip ${isEncrypt ? "chip-plain" : "chip-cipher"}`;
    el.inspColLabel.textContent = isEncrypt ? "Colonna (Chiaro)" : "Colonna (Cifrato)";
    el.inspResChip.className = `inspector-chip ${isEncrypt ? "chip-cipher" : "chip-plain"}`;
    el.inspResLabel.textContent = isEncrypt ? "Cella (Cifrato)" : "Cella (Chiaro)";
  }

  function renderAlignmentStrip() {
    const container = el.alignmentStrip;
    container.innerHTML = "";

    if (state.cipherSteps.length === 0) {
      const empty = document.createElement("div");
      empty.className = "tiles-empty";
      empty.textContent =
        "Inserisci un messaggio e una chiave valida per visualizzare l'allineamento carattere per carattere.";
      container.appendChild(empty);
      return;
    }

    const fragment = document.createDocumentFragment();
    const visibleSteps = state.steps.slice(0, MAX_VISIBLE_TILES);

    for (const step of visibleSteps) {
      if (step.type === "passthrough") {
        const div = document.createElement("div");
        div.className = "step-tile is-passthrough";
        div.setAttribute("role", "listitem");
        const label = step.char === " " ? "␣" : step.char === "\n" ? "↵" : step.char;
        div.innerHTML = `<span class="tile-pass-char">${escapeHtml(label)}</span><span class="tile-pass-char">·</span><span class="tile-pass-char">${escapeHtml(label)}</span>`;
        fragment.appendChild(div);
        continue;
      }

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "step-tile";
      btn.setAttribute("role", "listitem");
      btn.dataset.cipherOrder = String(step.cipherOrder);
      if (step.cipherOrder === state.selectedCipherIdx) {
        btn.classList.add("is-selected");
      }

      const inputClass = state.mode === "encrypt" ? "tile-input" : "tile-output";
      const outputClass = state.mode === "encrypt" ? "tile-output" : "tile-input";

      btn.innerHTML = `
        <span class="tile-row ${inputClass}" title="Input">${escapeHtml(step.inputChar)}</span>
        <span class="tile-row tile-key" title="Chiave">${escapeHtml(step.keyChar)}</span>
        <span class="tile-row ${outputClass}" title="Risultato">${escapeHtml(step.outputChar)}</span>
      `;
      fragment.appendChild(btn);
    }

    if (state.steps.length > MAX_VISIBLE_TILES) {
      const note = document.createElement("div");
      note.className = "tiles-empty";
      note.textContent = `+ altri ${state.steps.length - MAX_VISIBLE_TILES} caratteri...`;
      fragment.appendChild(note);
    }

    container.appendChild(fragment);
  }

  function renderSelectedStep() {
    const total = state.cipherSteps.length;

    if (total === 0) {
      el.stepCounter.textContent = "Passo 0 / 0";
      el.formulaBanner.innerHTML =
        `<span class="formula-math">Nessun carattere cifrabile attivo. Scrivi un testo e una chiave valida.</span>`;
      if (!state.manualInspect) {
        highlightTableCoords(null, null);
      }
      return;
    }

    // Clamp selected index
    if (state.selectedCipherIdx >= total) {
      state.selectedCipherIdx = 0;
    }
    if (state.selectedCipherIdx < 0) {
      state.selectedCipherIdx = total - 1;
    }

    const step = state.cipherSteps[state.selectedCipherIdx];
    const N = step.alphabetLen;
    const plainChar = state.alphabet[step.plainIdx];
    const keyChar = state.alphabet[step.keyIdx];
    const cipherChar = state.alphabet[step.cipherIdx];

    el.stepCounter.textContent = `Passo ${state.selectedCipherIdx + 1} / ${total}`;

    if (state.mode === "encrypt") {
      el.formulaBanner.innerHTML = `
        <div>
          Passo <strong>#${state.selectedCipherIdx + 1}</strong>:
          Chiaro <span class="formula-pill pill-plain">${plainChar} (${step.plainIdx})</span>
          + Chiave <span class="formula-pill pill-key">${keyChar} (${step.keyIdx})</span>
          → Cifrato <span class="formula-pill pill-cipher">${cipherChar} (${step.cipherIdx})</span>
        </div>
        <div class="formula-math">
          C = (${step.plainIdx} + ${step.keyIdx}) mod ${N} = ${step.cipherIdx} (${cipherChar})
        </div>
      `;
    } else {
      el.formulaBanner.innerHTML = `
        <div>
          Passo <strong>#${state.selectedCipherIdx + 1}</strong>:
          Cifrato <span class="formula-pill pill-cipher">${cipherChar} (${step.cipherIdx})</span>
          − Chiave <span class="formula-pill pill-key">${keyChar} (${step.keyIdx})</span>
          → Chiaro <span class="formula-pill pill-plain">${plainChar} (${step.plainIdx})</span>
        </div>
        <div class="formula-math">
          P = (${step.cipherIdx} − ${step.keyIdx} + ${N}) mod ${N} = ${step.plainIdx} (${plainChar})
        </div>
      `;
    }

    // Update tile selection state without rebuilding DOM
    const prevSelected = el.alignmentStrip.querySelector(".step-tile.is-selected");
    if (prevSelected) {
      prevSelected.classList.remove("is-selected");
    }
    const nextSelected = el.alignmentStrip.querySelector(
      `.step-tile[data-cipher-order="${state.selectedCipherIdx}"]`
    );
    if (nextSelected) {
      nextSelected.classList.add("is-selected");
      nextSelected.scrollIntoView({
        behavior: "smooth",
        block: "nearest",
        inline: "nearest",
      });
    }

    // Highlight intersection on the Vigenère table unless manually pinned
    if (!state.manualInspect) {
      const coords = getStepTableCoords(step);
      highlightTableCoords(coords.row, coords.col);
    }
  }

  function recalculate() {
    state.manualInspect = null;

    const result = computeVigenere(el.messageInput.value, el.keyInput.value, {
      mode: state.mode,
      alphabet: state.alphabet,
      preserveNonAlpha: state.preserveNonAlpha,
      preserveCase: state.preserveCase,
      groupByFive: state.groupByFive,
    });

    // Update key validation badge
    if (!result.normalizedKey) {
      el.normalizedKeyBadge.className = "badge badge-error";
      el.normalizedKeyBadge.textContent =
        state.alphabetKey === "21"
          ? "Chiave non valida: usa lettere A–Z (senza J, K, W, X, Y)"
          : "Chiave non valida: inserisci almeno una lettera (A–Z)";
    } else {
      el.normalizedKeyBadge.className = "badge badge-neutral";
      el.normalizedKeyBadge.textContent = `Chiave attiva: ${result.normalizedKey} (${result.normalizedKey.length})`;
    }

    state.steps = result.steps;
    state.cipherSteps = result.cipherSteps;

    // Update output textarea and counters
    el.messageOutput.value = result.output;
    const count = result.cipherSteps.length;
    el.inputStats.textContent =
      count === 1 ? "1 lettera cifrabile" : `${count} lettere cifrabili`;

    // Show/hide 5-letter grouping option when non-alpha chars are stripped
    el.groupFiveWrap.hidden = state.preserveNonAlpha;

    if (state.selectedCipherIdx >= state.cipherSteps.length) {
      state.selectedCipherIdx = 0;
    }
    if (state.cipherSteps.length === 0) {
      stopAnimation();
    }

    renderAlignmentStrip();
    renderSelectedStep();
  }

  // =========================================================================
  // Playback Animation
  // =========================================================================

  function startAnimation() {
    if (state.cipherSteps.length === 0) return;
    state.manualInspect = null;
    state.isPlaying = true;
    el.playPauseIcon.textContent = "❚❚";
    el.playPauseLabel.textContent = "Pausa";

    clearInterval(state.timerId);
    state.timerId = setInterval(() => {
      if (state.cipherSteps.length === 0) {
        stopAnimation();
        return;
      }
      state.selectedCipherIdx = (state.selectedCipherIdx + 1) % state.cipherSteps.length;
      renderSelectedStep();
    }, ANIMATION_INTERVAL_MS);
  }

  function stopAnimation() {
    state.isPlaying = false;
    clearInterval(state.timerId);
    state.timerId = null;
    el.playPauseIcon.textContent = "▶";
    el.playPauseLabel.textContent = "Anima";
  }

  // =========================================================================
  // Theme Handling
  // =========================================================================

  function applyTheme(theme) {
    el.html.setAttribute("data-theme", theme);
    el.themeToggleLabel.textContent = theme === "dark" ? "Tema chiaro" : "Tema scuro";
    try {
      localStorage.setItem("vigenere_theme", theme);
    } catch {
      // Ignore storage errors in restricted environments
    }
  }

  function initTheme() {
    let saved = null;
    try {
      saved = localStorage.getItem("vigenere_theme");
    } catch {
      saved = null;
    }
    if (saved === "dark" || saved === "light") {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      applyTheme("dark");
    } else {
      applyTheme("light");
    }
  }

  // =========================================================================
  // Helpers
  // =========================================================================

  function escapeHtml(text) {
    return text
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // =========================================================================
  // Event Listeners
  // =========================================================================

  function bindEvents() {
    // Theme toggle
    el.themeToggleBtn.addEventListener("click", () => {
      const current = el.html.getAttribute("data-theme");
      applyTheme(current === "dark" ? "light" : "dark");
    });

    // Mode toggle
    el.modeEncryptBtn.addEventListener("click", () => {
      if (state.mode === "encrypt") return;
      state.mode = "encrypt";
      updateModeLabels();
      buildVigenereTable(true);
      recalculate();
    });

    el.modeDecryptBtn.addEventListener("click", () => {
      if (state.mode === "decrypt") return;
      state.mode = "decrypt";
      updateModeLabels();
      buildVigenereTable(true);
      recalculate();
    });

    // Inputs & options
    el.keyInput.addEventListener("input", recalculate);
    el.messageInput.addEventListener("input", recalculate);

    el.alphabetSelect.addEventListener("change", () => {
      state.alphabetKey = el.alphabetSelect.value;
      state.alphabet = ALPHABETS[state.alphabetKey] || ALPHABETS["26"];
      updateModeLabels();
      buildVigenereTable(true);
      recalculate();
    });

    el.preserveNonAlpha.addEventListener("change", () => {
      state.preserveNonAlpha = el.preserveNonAlpha.checked;
      recalculate();
    });

    el.preserveCase.addEventListener("change", () => {
      state.preserveCase = el.preserveCase.checked;
      recalculate();
    });

    el.groupByFive.addEventListener("change", () => {
      state.groupByFive = el.groupByFive.checked;
      recalculate();
    });

    // Random key generator
    el.randomKeyBtn.addEventListener("click", () => {
      const validPool = RANDOM_KEY_POOL.filter(
        (word) => normalizeKey(word, state.alphabet).length === word.length
      );
      const candidates = validPool.filter((w) => w !== el.keyInput.value.trim().toUpperCase());
      const pick =
        candidates[Math.floor(Math.random() * candidates.length)] ||
        validPool[0] ||
        "SEGRETO";
      el.keyInput.value = pick;
      recalculate();
    });

    // Preset example cycle
    el.loadExampleBtn.addEventListener("click", () => {
      stopAnimation();
      state.exampleIndex = (state.exampleIndex + 1) % EXAMPLES.length;
      const ex = EXAMPLES[state.exampleIndex];
      const modeChanged = state.mode !== ex.mode;
      state.mode = ex.mode;
      el.keyInput.value = ex.key;
      el.messageInput.value = ex.message;
      state.selectedCipherIdx = 0;
      updateModeLabels();
      if (modeChanged) {
        buildVigenereTable(true);
      }
      recalculate();
    });

    // Clear input
    el.clearBtn.addEventListener("click", () => {
      stopAnimation();
      el.messageInput.value = "";
      recalculate();
      el.messageInput.focus();
    });

    // Swap output -> input & toggle mode
    el.swapBtn.addEventListener("click", () => {
      const currentOutput = el.messageOutput.value;
      if (!currentOutput) return;
      stopAnimation();
      state.mode = state.mode === "encrypt" ? "decrypt" : "encrypt";
      el.messageInput.value = currentOutput;
      state.selectedCipherIdx = 0;
      updateModeLabels();
      buildVigenereTable(true);
      recalculate();
    });

    // Copy result
    el.copyBtn.addEventListener("click", async () => {
      const text = el.messageOutput.value;
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        el.copyBtnLabel.textContent = "Copiato!";
      } catch {
        el.messageOutput.select();
        document.execCommand("copy");
        el.copyBtnLabel.textContent = "Copiato!";
      }
      setTimeout(() => {
        el.copyBtnLabel.textContent = "Copia";
      }, 1600);
    });

    // Download .txt
    el.downloadBtn.addEventListener("click", () => {
      const text = el.messageOutput.value;
      if (!text) return;
      const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.mode === "encrypt" ? "messaggio-cifrato.txt" : "messaggio-decifrato.txt";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    // Alignment tile clicks (event delegation)
    el.alignmentStrip.addEventListener("click", (evt) => {
      const tile = evt.target.closest(".step-tile[data-cipher-order]");
      if (!tile) return;
      stopAnimation();
      state.manualInspect = null;
      state.selectedCipherIdx = Number(tile.dataset.cipherOrder);
      renderSelectedStep();
    });

    // Playback buttons
    el.playPauseBtn.addEventListener("click", () => {
      if (state.isPlaying) {
        stopAnimation();
      } else {
        startAnimation();
      }
    });

    el.prevStepBtn.addEventListener("click", () => {
      if (state.cipherSteps.length === 0) return;
      stopAnimation();
      state.manualInspect = null;
      state.selectedCipherIdx =
        (state.selectedCipherIdx - 1 + state.cipherSteps.length) % state.cipherSteps.length;
      renderSelectedStep();
    });

    el.nextStepBtn.addEventListener("click", () => {
      if (state.cipherSteps.length === 0) return;
      stopAnimation();
      state.manualInspect = null;
      state.selectedCipherIdx = (state.selectedCipherIdx + 1) % state.cipherSteps.length;
      renderSelectedStep();
    });

    // Interactive Vigenère table hover & click
    el.vigenereTable.addEventListener("mouseover", (evt) => {
      const cell = evt.target.closest("td[data-row][data-col]");
      if (!cell || state.isPlaying) return;
      const row = Number(cell.dataset.row);
      const col = Number(cell.dataset.col);
      highlightTableCoords(row, col);
    });

    el.vigenereTable.addEventListener("mouseleave", () => {
      if (state.manualInspect) {
        highlightTableCoords(state.manualInspect.row, state.manualInspect.col);
      } else if (state.cipherSteps.length > 0) {
        const step = state.cipherSteps[state.selectedCipherIdx];
        const coords = getStepTableCoords(step);
        highlightTableCoords(coords.row, coords.col);
      } else {
        highlightTableCoords(null, null);
      }
    });

    el.vigenereTable.addEventListener("click", (evt) => {
      const cell = evt.target.closest("td[data-row][data-col]");
      if (!cell) return;
      stopAnimation();
      const row = Number(cell.dataset.row);
      const col = Number(cell.dataset.col);
      state.manualInspect = { row, col };
      highlightTableCoords(row, col);
    });

    el.resetHighlightBtn.addEventListener("click", () => {
      state.manualInspect = null;
      renderSelectedStep();
    });
  }

  // =========================================================================
  // Initialization
  // =========================================================================
  function init() {
    initTheme();
    buildVigenereTable();
    updateModeLabels();
    bindEvents();
    recalculate();
  }

  init();
})();
