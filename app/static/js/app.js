/* ==========================================================================
   VeriNIT — Client-Side Interactions (Strict CSP: External Script Only)
   Zero inline handlers, zero inline styles, pure textContent DOM updates.
   ========================================================================== */

(function () {
  "use strict";

  var NIT_WITH_DV_RE = /^\d{8,10}-\d$/;
  var NIT_PLAIN_RE = /^\d{8,10}$/;

  function copyTextToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var helper = document.createElement("textarea");
        helper.value = text;
        helper.setAttribute("readonly", "readonly");
        helper.className = "sr-only";
        document.body.appendChild(helper);
        helper.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(helper);
        if (ok) {
          resolve();
        } else {
          reject(new Error("No se pudo copiar al portapapeles."));
        }
      } catch (err) {
        reject(err);
      }
    });
  }

  function flashButtonLabel(button, temporaryLabel) {
    if (!button) {
      return;
    }
    if (!button.dataset.originalLabel) {
      button.dataset.originalLabel = button.textContent.trim();
    }
    button.textContent = temporaryLabel;
    window.setTimeout(function () {
      if (button.dataset.originalLabel) {
        button.textContent = button.dataset.originalLabel;
      }
    }, 2200);
  }

  function updateNitFeedback(input) {
    if (!input) {
      return;
    }
    var form = input.closest("form") || document;
    var feedback = form.querySelector("[data-nit-feedback]");
    if (!feedback) {
      return;
    }

    var raw = input.value.trim();
    feedback.classList.remove("is-valid", "is-invalid");

    if (!raw) {
      feedback.textContent = "Formato esperado: 9 dígitos + dígito de verificación (ej. 900100201-8).";
      return;
    }

    var compact = raw.replace(/\./g, "").replace(/\s+/g, "");
    if (NIT_WITH_DV_RE.test(compact)) {
      feedback.textContent = "Formato de NIT válido con dígito de verificación.";
      feedback.classList.add("is-valid");
    } else if (NIT_PLAIN_RE.test(compact)) {
      feedback.textContent = "NIT numérico detectado; puedes incluir el guion y dígito de verificación (-D).";
      feedback.classList.add("is-valid");
    } else {
      feedback.textContent = "Revisa el formato del NIT: utiliza 8 a 10 dígitos y opcionalmente -DV (ej. 900100201-8).";
      feedback.classList.add("is-invalid");
    }
  }

  function updatePasswordPolicy(input) {
    if (!input) {
      return;
    }
    var container = input.closest(".form-group");
    if (!container) {
      return;
    }
    var val = input.value || "";
    var checks = {
      len: val.length >= 10 && val.length <= 128,
      upper: /[A-Z]/.test(val),
      lower: /[a-z]/.test(val),
      digit: /\d/.test(val),
      symbol: /[^A-Za-z0-9]/.test(val)
    };

    Object.keys(checks).forEach(function (key) {
      var pill = container.querySelector('[data-policy="' + key + '"]');
      if (pill) {
        pill.classList.toggle("is-met", checks[key]);
      }
    });
  }

  function handleRefreshCaptcha(button) {
    var box = button.closest(".captcha-box") || button.closest("form") || document;
    var img = box.querySelector("[data-captcha-img]");
    var hiddenId = box.querySelector("[data-captcha-id]");
    var answerInput = box.querySelector('input[name="captcha_answer"]');

    button.disabled = true;

    fetch("/api/captcha", {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store"
    })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("Error HTTP " + response.status);
        }
        return response.json();
      })
      .then(function (data) {
        var newId = data.captcha_id || data.id;
        if (!newId) {
          throw new Error("Respuesta de CAPTCHA incompleta.");
        }
        var svgUrl = data.image_url || "/captcha/" + encodeURIComponent(newId) + ".svg";
        if (img) {
          img.setAttribute("src", svgUrl + "?t=" + Date.now());
        }
        if (hiddenId) {
          hiddenId.value = newId;
        }
        if (answerInput) {
          answerInput.value = "";
          answerInput.focus();
        }
      })
      .catch(function () {
        flashButtonLabel(button, "Reintentar");
      })
      .finally(function () {
        button.disabled = false;
      });
  }

  function handleFillNit(trigger) {
    var nit = trigger.getAttribute("data-fill-nit");
    var nitInput = document.querySelector("[data-nit-input]");
    if (!nit || !nitInput) {
      return;
    }

    nitInput.value = nit;
    updateNitFeedback(nitInput);

    var allPills = document.querySelectorAll("[data-fill-nit]");
    allPills.forEach(function (el) {
      el.classList.toggle("is-selected", el === trigger);
    });

    var queryCard = document.getElementById("nit-query-card") || nitInput.closest("form");
    if (queryCard && typeof queryCard.scrollIntoView === "function") {
      queryCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    var form = nitInput.closest("form");
    var captchaAnswer = form ? form.querySelector('input[name="captcha_answer"]') : null;
    if (captchaAnswer) {
      captchaAnswer.focus();
    } else {
      nitInput.focus();
    }
  }

  function handleFillEmail(trigger) {
    var email = trigger.getAttribute("data-fill-email");
    var emailInput = document.getElementById("email");
    if (!email || !emailInput) {
      return;
    }
    emailInput.value = email;
    var pwdInput = document.getElementById("password");
    if (pwdInput) {
      pwdInput.focus();
    }
  }

  function handleCopyJson(button) {
    var contentEl = document.getElementById("signed-json-content");
    if (!contentEl) {
      return;
    }
    var raw = contentEl.textContent || "";
    copyTextToClipboard(raw)
      .then(function () {
        flashButtonLabel(button, "¡Copiado!");
      })
      .catch(function () {
        flashButtonLabel(button, "Error al copiar");
      });
  }

  function handleCopyBackupCodes(button) {
    var listEl = document.getElementById("backup-codes-list");
    if (!listEl) {
      return;
    }
    var items = listEl.querySelectorAll(".backup-code-item");
    var codes = [];
    items.forEach(function (item) {
      var code = (item.textContent || "").trim();
      if (code) {
        codes.push(code);
      }
    });
    if (!codes.length) {
      return;
    }
    copyTextToClipboard(codes.join("\n"))
      .then(function () {
        flashButtonLabel(button, "¡Códigos copiados!");
      })
      .catch(function () {
        flashButtonLabel(button, "Error al copiar");
      });
  }

  function handleTamperDemo(button) {
    var textarea = document.getElementById("verify-json-input");
    var feedback = document.querySelector("[data-tamper-feedback]");
    if (!textarea) {
      return;
    }

    var raw = textarea.value.trim();
    if (!raw) {
      if (feedback) {
        feedback.textContent = "Primero pega el JSON firmado de un informe para simular su alteración.";
      }
      textarea.focus();
      return;
    }

    var parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      if (feedback) {
        feedback.textContent = "El contenido actual no es un JSON válido; pega un sobre JSON firmado completo.";
      }
      return;
    }

    var detailMsg = "";
    if (
      parsed &&
      parsed.payload &&
      parsed.payload.assessment &&
      typeof parsed.payload.assessment.risk_score === "number"
    ) {
      var prevAssessmentScore = parsed.payload.assessment.risk_score;
      var nextAssessmentScore = prevAssessmentScore === 100 ? 99 : prevAssessmentScore + 1;
      parsed.payload.assessment.risk_score = nextAssessmentScore;
      detailMsg =
        "Alteración simulada: payload.assessment.risk_score cambiado de " +
        prevAssessmentScore +
        " a " +
        nextAssessmentScore +
        ". Haz clic en verificar para comprobar la detección criptográfica.";
    } else if (
      parsed &&
      parsed.payload &&
      parsed.payload.risk_assessment &&
      typeof parsed.payload.risk_assessment.score === "number"
    ) {
      var prevScore = parsed.payload.risk_assessment.score;
      var nextScore = prevScore === 100 ? 99 : prevScore + 1;
      parsed.payload.risk_assessment.score = nextScore;
      detailMsg =
        "Alteración simulada: payload.risk_assessment.score cambiado de " +
        prevScore +
        " a " +
        nextScore +
        ". Haz clic en verificar para comprobar la detección criptográfica.";
    } else if (
      parsed &&
      parsed.payload &&
      parsed.payload.company &&
      typeof parsed.payload.company.legal_name === "string"
    ) {
      var name = parsed.payload.company.legal_name;
      parsed.payload.company.legal_name = name.endsWith(".") ? name.slice(0, -1) : name + ".";
      detailMsg =
        "Alteración simulada: se modificó 1 carácter en payload.company.legal_name. Verifica ahora para detectar la ruptura.";
    } else if (parsed && parsed.payload && typeof parsed.payload.risk_score === "number") {
      var prev = parsed.payload.risk_score;
      parsed.payload.risk_score = prev === 100 ? 99 : prev + 1;
      detailMsg =
        "Alteración simulada: payload.risk_score modificado de " + prev + " a " + parsed.payload.risk_score + ".";
    } else if (parsed && typeof parsed === "object" && parsed !== null) {
      if (parsed.payload && typeof parsed.payload === "object") {
        parsed.payload._tampered = true;
      } else {
        parsed._tampered = true;
      }
      detailMsg = "Alteración simulada sobre el JSON firmado. Verifica ahora para comprobar la detección.";
    }

    textarea.value = JSON.stringify(parsed, null, 2);
    if (feedback) {
      feedback.textContent = detailMsg;
    }
    flashButtonLabel(button, "Alteración aplicada");
  }

  function handleToggleNav(button) {
    var navPanel = document.getElementById("site-nav-panel");
    if (!navPanel) {
      return;
    }
    var isOpen = navPanel.classList.toggle("is-open");
    button.setAttribute("aria-expanded", isOpen ? "true" : "false");
  }

  document.addEventListener("click", function (event) {
    var actionTarget = event.target.closest("[data-action]");
    if (actionTarget) {
      var action = actionTarget.getAttribute("data-action");
      if (action === "refresh-captcha") {
        event.preventDefault();
        handleRefreshCaptcha(actionTarget);
        return;
      }
      if (action === "print-report") {
        event.preventDefault();
        window.print();
        return;
      }
      if (action === "copy-json") {
        event.preventDefault();
        handleCopyJson(actionTarget);
        return;
      }
      if (action === "copy-backup-codes") {
        event.preventDefault();
        handleCopyBackupCodes(actionTarget);
        return;
      }
      if (action === "tamper-demo") {
        event.preventDefault();
        handleTamperDemo(actionTarget);
        return;
      }
      if (action === "toggle-nav") {
        event.preventDefault();
        handleToggleNav(actionTarget);
        return;
      }
    }

    var fillNitTarget = event.target.closest("[data-fill-nit]");
    if (fillNitTarget) {
      event.preventDefault();
      handleFillNit(fillNitTarget);
      return;
    }

    var fillEmailTarget = event.target.closest("[data-fill-email]");
    if (fillEmailTarget) {
      event.preventDefault();
      handleFillEmail(fillEmailTarget);
    }
  });

  document.addEventListener("input", function (event) {
    var target = event.target;
    if (!target) {
      return;
    }
    if (target.hasAttribute("data-nit-input")) {
      updateNitFeedback(target);
    }
    if (target.hasAttribute("data-password-strength")) {
      updatePasswordPolicy(target);
    }
  });

  document.addEventListener("DOMContentLoaded", function () {
    var nitInput = document.querySelector("[data-nit-input]");
    if (nitInput && nitInput.value) {
      updateNitFeedback(nitInput);
    }

    var pwdInputs = document.querySelectorAll("[data-password-strength]");
    pwdInputs.forEach(function (input) {
      if (input.value) {
        updatePasswordPolicy(input);
      }
    });

    if (document.body && document.body.dataset.printMode === "true") {
      window.setTimeout(function () {
        window.print();
      }, 250);
    }
  });
})();
