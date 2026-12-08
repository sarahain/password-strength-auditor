(function () {
  "use strict";

  const COMMANDS = ["about", "analyze", "demo", "results", "policy", "policy set", "policy reset", "hashlab",
    "hashlab run", "hashlab tool", "report", "report json", "export txt", "export json", "clear", "cls", "help"];
  const screen = document.getElementById("screen");
  const form = document.getElementById("prompt-form");
  const commandInput = document.getElementById("command-input");
  const passwordInput = document.getElementById("password-input");
  const promptLabel = document.getElementById("prompt");

  let sessionId = sessionStorage.getItem("psa_session") || "";
  let history = [];
  let historyIndex = 0;
  let awaitingPassword = false;
  let busy = false;

  function appendEntry(html, className) {
    const entry = document.createElement("div");
    entry.className = "entry" + (className ? " " + className : "");
    entry.innerHTML = html;  // server output is HTML-escaped and only contains span tags
    screen.appendChild(entry);
    screen.scrollTop = screen.scrollHeight;
  }

  function appendEcho(text) {
    const entry = document.createElement("div");
    entry.className = "entry echo";
    entry.textContent = text;
    screen.appendChild(entry);
  }

  function setPasswordMode(enabled) {
    awaitingPassword = enabled;
    passwordInput.value = "";
    commandInput.classList.toggle("hidden", enabled);
    passwordInput.classList.toggle("hidden", !enabled);
    promptLabel.textContent = enabled ? "Password (hidden):" : "psa>";
    promptLabel.classList.toggle("secret", enabled);
    (enabled ? passwordInput : commandInput).focus();
  }

  function download(file) {
    const type = file.filename.endsWith(".json") ? "application/json" : "text/plain";
    const url = URL.createObjectURL(new Blob([file.content], { type: type }));
    const link = document.createElement("a");
    link.href = url;
    link.download = file.filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function send(payload) {
    busy = true;
    payload.session_id = sessionId;
    try {
      const response = await fetch("/api/command", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      sessionId = result.session_id;
      sessionStorage.setItem("psa_session", sessionId);
      if (result.clear) screen.innerHTML = "";
      if (result.output) appendEntry(result.output);
      if (result.download) download(result.download);
      if (result.needs_password) {
        appendEntry('<span class="t-dim">Enter a password. It is masked, sent only to this localhost server, and never stored. Esc cancels.</span>');
        setPasswordMode(true);
      }
    } catch (error) {
      appendEntry('<span class="t-red">Could not reach the local server. Is server.py running?</span>');
    } finally {
      busy = false;
    }
  }

  function runCommand(command) {
    if (busy) return;
    if (awaitingPassword) setPasswordMode(false);
    appendEcho("psa> " + command);
    if (command.trim()) {
      history.push(command);
      historyIndex = history.length;
    }
    send({ command: command });
  }

  // The form has two inputs, so browsers do not submit it on Enter by themselves.
  [commandInput, passwordInput].forEach(function (input) {
    input.addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
        submitLine();
      }
    });
  });

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    submitLine();
  });

  function submitLine() {
    if (busy) return;
    if (awaitingPassword) {
      const password = passwordInput.value;
      passwordInput.value = "";
      setPasswordMode(false);
      appendEcho("Password (hidden): " + "*".repeat(Math.min(password.length, 32)));
      appendEntry('<span class="t-dim">Analyzing...</span>');
      send({ mode: "password", password: password }).then(function () {
        const pending = Array.from(screen.querySelectorAll(".entry")).find(function (e) {
          return e.textContent === "Analyzing...";
        });
        if (pending) pending.remove();
      });
      return;
    }
    const command = commandInput.value;
    commandInput.value = "";
    runCommand(command);
  }

  passwordInput.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      setPasswordMode(false);
      appendEntry('<span class="t-dim">Password entry cancelled.</span>');
    }
  });

  commandInput.addEventListener("keydown", function (event) {
    if (event.key === "ArrowUp" && historyIndex > 0) {
      historyIndex -= 1;
      commandInput.value = history[historyIndex];
      event.preventDefault();
    } else if (event.key === "ArrowDown") {
      historyIndex = Math.min(history.length, historyIndex + 1);
      commandInput.value = history[historyIndex] || "";
      event.preventDefault();
    } else if (event.key === "Tab") {
      event.preventDefault();
      const typed = commandInput.value.toLowerCase();
      const matches = COMMANDS.filter(function (c) { return c.startsWith(typed); });
      if (matches.length === 1) {
        commandInput.value = matches[0] + " ";
      } else if (matches.length > 1) {
        appendEntry('<span class="t-dim">' + matches.join("   ") + "</span>");
      }
    } else if (event.key === "l" && event.ctrlKey) {
      event.preventDefault();
      screen.innerHTML = "";
    }
  });

  const layout = document.querySelector(".layout");
  const keyPanel = document.getElementById("keypanel");
  const keyOpen = document.getElementById("key-open");
  function setKeyVisible(visible) {
    keyPanel.classList.toggle("hidden", !visible);
    keyOpen.classList.toggle("hidden", visible);
    layout.classList.toggle("key-hidden", !visible);
    localStorage.setItem("psa_key_hidden", visible ? "" : "1");
  }
  document.getElementById("key-toggle").addEventListener("click", function () { setKeyVisible(false); });
  keyOpen.addEventListener("click", function () { setKeyVisible(true); });
  setKeyVisible(!localStorage.getItem("psa_key_hidden"));

  document.querySelectorAll(".quick, .key").forEach(function (button) {
    button.addEventListener("click", function () {
      runCommand(button.dataset.command);
      (awaitingPassword ? passwordInput : commandInput).focus();
    });
  });

  document.getElementById("terminal").addEventListener("click", function () {
    if (!window.getSelection().toString()) (awaitingPassword ? passwordInput : commandInput).focus();
  });

  appendEntry('<span class="t-blue t-bold">Password Strength Analyzer and Policy Auditor - web terminal</span>\n' +
    'Type <span class="t-cyan">help</span> for commands, or click a section on the left or a command in the Command Key on the right.\n' +
    '<span class="t-orange">Do not enter active personal passwords into untrusted or remotely hosted applications.</span>');
  commandInput.focus();
})();
