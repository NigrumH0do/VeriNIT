/* ==========================================================================
   VeriNIT — Client-Side Interactions (Strict CSP: External Script Only)
   Zero inline handlers, zero inline styles, pure textContent DOM updates.
   ========================================================================== */

(function () {
  "use strict";

  var NIT_WITH_DV_RE = /^\d{6,10}-\d$/;
  var NIT_PLAIN_RE = /^\d{6,10}$/;
  var DIAN_WEIGHTS = [3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71];

  function calculateDianCheckDigit(baseDigits) {
    var total = 0;
    var len = baseDigits.length;
    for (var i = 0; i < len; i += 1) {
      var digit = parseInt(baseDigits.charAt(len - 1 - i), 10);
      total += digit * DIAN_WEIGHTS[i];
    }
    var rem = total % 11;
    return rem > 1 ? 11 - rem : rem;
  }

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
      feedback.textContent = "Formato esperado: 6 a 10 dígitos + guion + dígito de verificación DIAN (ej. 899999068-1).";
      return;
    }

    var compact = raw.replace(/\./g, "").replace(/\s+/g, "");
    if (NIT_WITH_DV_RE.test(compact)) {
      var parts = compact.split("-");
      var expectedDv = calculateDianCheckDigit(parts[0]);
      if (parseInt(parts[1], 10) === expectedDv) {
        feedback.textContent = "NIT válido con dígito de verificación DIAN (módulo 11) correcto.";
        feedback.classList.add("is-valid");
      } else {
        feedback.textContent =
          "Dígito de verificación inválido para " + parts[0] + " (dígito DIAN esperado: -" + expectedDv + ").";
        feedback.classList.add("is-invalid");
      }
    } else if (NIT_PLAIN_RE.test(compact)) {
      var suggestedDv = calculateDianCheckDigit(compact);
      feedback.textContent =
        "Incluye el guion y el dígito de verificación obligatorio (sugerido: " + compact + "-" + suggestedDv + ").";
      feedback.classList.add("is-invalid");
    } else {
      feedback.textContent = "Formato inválido: usa 6 a 10 dígitos seguidos de -DV (ej. 899999068-1 o 900100201-8).";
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
      len: val.length >= 12 && val.length <= 128,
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

  function handleCopySecret(button) {
    var secretEl = document.getElementById("totp-manual-secret");
    if (!secretEl) {
      return;
    }
    var raw = (secretEl.textContent || "").trim();
    if (!raw) {
      return;
    }
    copyTextToClipboard(raw)
      .then(function () {
        flashButtonLabel(button, "¡Secreto copiado!");
      })
      .catch(function () {
        flashButtonLabel(button, "Error al copiar");
      });
  }

  function extractErrorMessage(data, fallback) {
    if (!data) {
      return fallback;
    }
    if (typeof data.detail === "string" && data.detail.trim()) {
      return data.detail.trim();
    }
    if (Array.isArray(data.detail) && data.detail.length > 0) {
      var msgs = data.detail
        .map(function (item) {
          return item && item.msg ? String(item.msg) : "";
        })
        .filter(Boolean);
      if (msgs.length > 0) {
        return msgs.join(" · ");
      }
    }
    if (typeof data.error_message === "string" && data.error_message.trim()) {
      return data.error_message.trim();
    }
    if (typeof data.message === "string" && data.message.trim()) {
      return data.message.trim();
    }
    return fallback;
  }

  function setAsyncStatus(box, opts) {
    if (!box) {
      return;
    }
    box.classList.remove("is-hidden", "is-error", "is-done");
    if (opts.variant === "error") {
      box.classList.add("is-error");
    } else if (opts.variant === "done") {
      box.classList.add("is-done");
    }
    var titleEl = box.querySelector("[data-async-title]");
    var stateEl = box.querySelector("[data-async-state]");
    var detailEl = box.querySelector("[data-async-detail]");
    var progressEl = box.querySelector("[data-async-progress]");

    if (titleEl && typeof opts.title === "string") {
      titleEl.textContent = opts.title;
    }
    if (stateEl && typeof opts.state === "string") {
      stateEl.textContent = opts.state;
    }
    if (detailEl && typeof opts.detail === "string") {
      detailEl.textContent = opts.detail;
    }
    if (progressEl && typeof opts.progress === "number") {
      progressEl.value = opts.progress;
      progressEl.textContent = opts.progress + "%";
    }
  }

  function handleAsyncNitQuery(form, event) {
    var asyncCheckbox = form.querySelector("[data-async-mode]");
    if (!asyncCheckbox || !asyncCheckbox.checked) {
      return;
    }

    event.preventDefault();

    var nitInput = form.querySelector('input[name="nit"]');
    var csrfInput = form.querySelector('input[name="csrf_token"]');
    var captchaIdInput = form.querySelector('input[name="captcha_id"]');
    var captchaAnswerInput = form.querySelector('input[name="captcha_answer"]');
    var submitBtn = form.querySelector('button[type="submit"]');
    var statusBox = form.querySelector("[data-async-status]") || document.getElementById("async-job-status");

    var nitVal = nitInput ? nitInput.value.trim() : "";
    if (!nitVal) {
      if (nitInput) {
        nitInput.focus();
      }
      return;
    }

    var payload = {
      nit: nitVal,
      async_mode: true
    };
    if (captchaIdInput && captchaIdInput.value) {
      payload.captcha_id = captchaIdInput.value;
    }
    if (captchaAnswerInput && captchaAnswerInput.value) {
      payload.captcha_answer = captchaAnswerInput.value.trim();
    }

    var headers = {
      "Content-Type": "application/json",
      Accept: "application/json"
    };
    if (csrfInput && csrfInput.value) {
      headers["X-CSRF-Token"] = csrfInput.value;
    }

    if (submitBtn) {
      submitBtn.disabled = true;
    }

    setAsyncStatus(statusBox, {
      title: "Encolando consulta OSINT en segundo plano…",
      state: "sending",
      detail: "Enviando solicitud para NIT " + nitVal + " a POST /api/consulta.",
      progress: 15
    });

    function reenableSubmit() {
      if (submitBtn) {
        submitBtn.disabled = false;
      }
    }

    function redirectToReport(reportId) {
      setAsyncStatus(statusBox, {
        variant: "done",
        title: "Informe OSINT completado y firmado",
        state: "completed",
        detail: "Redirigiendo al informe #" + reportId + "…",
        progress: 100
      });
      window.setTimeout(function () {
        window.location.assign("/reports/" + encodeURIComponent(String(reportId)));
      }, 350);
    }

    function pollJob(jobId, attempt) {
      var maxAttempts = 90;
      if (attempt > maxAttempts) {
        setAsyncStatus(statusBox, {
          variant: "error",
          title: "Tiempo de espera agotado",
          state: "timeout",
          detail: "El trabajo #" + jobId + " sigue en proceso. Recarga el panel en unos segundos para ver el informe.",
          progress: 90
        });
        reenableSubmit();
        return;
      }

      fetch("/api/consulta/jobs/" + encodeURIComponent(String(jobId)), {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "same-origin",
        cache: "no-store"
      })
        .then(function (resp) {
          return resp.json().catch(function () {
            return {};
          }).then(function (body) {
            return { ok: resp.ok, status: resp.status, body: body };
          });
        })
        .then(function (result) {
          if (!result.ok) {
            setAsyncStatus(statusBox, {
              variant: "error",
              title: "Error al consultar estado del trabajo",
              state: "HTTP " + result.status,
              detail: extractErrorMessage(result.body, "No fue posible consultar el progreso del trabajo."),
              progress: 100
            });
            reenableSubmit();
            return;
          }

          var job = result.body || {};
          var jobStatus = String(job.status || "pending").toLowerCase();
          var reportId = job.report_id;

          if (jobStatus === "completed" && reportId) {
            redirectToReport(reportId);
            return;
          }

          if (jobStatus === "failed" || jobStatus === "error") {
            setAsyncStatus(statusBox, {
              variant: "error",
              title: "La consulta en segundo plano falló",
              state: jobStatus,
              detail: extractErrorMessage(job, "Ocurrió un error al consultar las fuentes OSINT."),
              progress: 100
            });
            reenableSubmit();
            return;
          }

          var pct = Math.min(92, 25 + attempt * 6);
          setAsyncStatus(statusBox, {
            title: "Consultando fuentes OSINT en paralelo…",
            state: jobStatus,
            detail: "Trabajo #" + jobId + " (" + jobStatus + ") · verificación " + attempt + " en curso.",
            progress: pct
          });

          window.setTimeout(function () {
            pollJob(jobId, attempt + 1);
          }, 1000);
        })
        .catch(function () {
          setAsyncStatus(statusBox, {
            variant: "error",
            title: "Error de red durante el seguimiento",
            state: "offline",
            detail: "No se pudo contactar /api/consulta/jobs/" + jobId + ". Verifica tu conexión.",
            progress: 100
          });
          reenableSubmit();
        });
    }

    fetch("/api/consulta", {
      method: "POST",
      headers: headers,
      credentials: "same-origin",
      cache: "no-store",
      body: JSON.stringify(payload)
    })
      .then(function (resp) {
        return resp.json().catch(function () {
          return {};
        }).then(function (body) {
          return { ok: resp.ok, status: resp.status, body: body };
        });
      })
      .then(function (result) {
        if (!result.ok) {
          setAsyncStatus(statusBox, {
            variant: "error",
            title: "No se pudo iniciar la consulta",
            state: "HTTP " + result.status,
            detail: extractErrorMessage(result.body, "Verifica el NIT ingresado e intenta nuevamente."),
            progress: 100
          });
          reenableSubmit();
          var refreshBtn = form.querySelector('[data-action="refresh-captcha"]');
          if (refreshBtn) {
            handleRefreshCaptcha(refreshBtn);
          }
          return;
        }

        var data = result.body || {};
        var immediateReportId = data.report_id;
        var jobId = data.job_id || data.id;
        var initialStatus = String(data.status || "pending").toLowerCase();

        if (immediateReportId && (initialStatus === "completed" || !jobId)) {
          redirectToReport(immediateReportId);
          return;
        }

        if (!jobId) {
          setAsyncStatus(statusBox, {
            variant: "error",
            title: "Respuesta inesperada del servidor",
            state: "invalid",
            detail: "El servidor no devolvió un identificador de trabajo ni de informe.",
            progress: 100
          });
          reenableSubmit();
          return;
        }

        setAsyncStatus(statusBox, {
          title: "Consulta encolada — consultando progreso…",
          state: initialStatus,
          detail: "Trabajo #" + jobId + " creado. Consultando fuentes públicas en paralelo…",
          progress: 30
        });
        window.setTimeout(function () {
          pollJob(jobId, 1);
        }, 700);
      })
      .catch(function () {
        setAsyncStatus(statusBox, {
          variant: "error",
          title: "Error de conexión",
          state: "network_error",
          detail: "No se pudo contactar POST /api/consulta. Intenta nuevamente.",
          progress: 100
        });
        reenableSubmit();
      });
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
      if (action === "copy-secret") {
        event.preventDefault();
        handleCopySecret(actionTarget);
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

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (form && form.hasAttribute && form.hasAttribute("data-nit-query-form")) {
      handleAsyncNitQuery(form, event);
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
