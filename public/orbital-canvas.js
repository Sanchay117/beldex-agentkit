/**
 * Interactive 3D cryptographic ring-signature torus knot canvas.
 * Adapted from UI-elements/atlas/demos/orbital-study (zero dependencies),
 * retinted in Beldex emerald-jade and cyan with live payment pulse reactivity.
 */
export function initOrbitalCanvas() {
  const host = document.getElementById("orbital-stage");
  const canvas = document.getElementById("orbital-canvas");
  if (!host || !canvas) return { pulse: () => {} };

  const ctx = canvas.getContext("2d");
  if (!ctx) return { pulse: () => {} };

  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const tau = 2 * Math.PI;
  const points = [];

  for (let col = 0; col < 190; col++) {
    const t = (tau * col) / 190;
    const angle = 2 * t;
    const radius = 1.52 + 0.54 * Math.cos(3 * t);
    for (let row = 0; row < 14; row++) {
      const spin = (tau * row) / 14 + t;
      const tube = 0.27 + 0.1 * Math.sin(3 * t + 0.7);
      const spread = radius + tube * Math.cos(spin);
      points.push([
        spread * Math.cos(angle),
        0.64 * Math.sin(3 * t) + tube * Math.sin(spin),
        spread * Math.sin(angle),
        0.5 + 0.5 * Math.sin(t * 1.5 + spin * 0.7),
      ]);
    }
  }

  const pointer = { x: 0, y: 0, cx: 0, cy: 0 };
  let pulseMode = "idle"; // "idle" | "allow" | "deny" | "warn"
  let pulseStrength = 0;
  let width = 0;
  let height = 0;
  let ratio = 1;
  let rafId = null;

  const palettes = {
    idle: ["0, 212, 138", "56, 189, 248", "167, 243, 208"],
    allow: ["16, 232, 152", "52, 211, 153", "209, 250, 229"],
    warn: ["245, 158, 11", "251, 191, 36", "254, 243, 199"],
    deny: ["239, 68, 68", "248, 113, 113", "254, 202, 202"],
  };

  function resize() {
    width = host.clientWidth;
    height = host.clientHeight;
    ratio = Math.min(devicePixelRatio || 1, 1.75);
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (reduced.matches) draw(0);
  }

  function draw(time) {
    if (!width || !height) return;
    ctx.clearRect(0, 0, width, height);

    const cx = width * 0.5;
    const cy = height * 0.5;
    const scale = Math.min(width * 0.175, height * 0.24) * (1 + pulseStrength * 0.08);

    // Subtle radial optical halo
    const halo = ctx.createRadialGradient(cx, cy, 0, cx, cy, scale * 3.1);
    const activeColor =
      pulseMode === "deny"
        ? "239, 68, 68"
        : pulseMode === "warn"
          ? "245, 158, 11"
          : "0, 212, 138";
    halo.addColorStop(0, `rgba(${activeColor}, ${0.22 + pulseStrength * 0.18})`);
    halo.addColorStop(0.52, "rgba(14, 165, 233, 0.08)");
    halo.addColorStop(1, "rgba(6, 9, 14, 0)");
    ctx.fillStyle = halo;
    ctx.fillRect(0, 0, width, height);

    // Dashed orbital verification ring
    ctx.strokeStyle = `rgba(${activeColor}, ${0.22 + pulseStrength * 0.24})`;
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 6]);
    ctx.beginPath();
    ctx.ellipse(cx, cy, scale * 2.35, scale * 1.48, -0.25, 0, tau);
    ctx.stroke();
    ctx.setLineDash([]);

    pointer.cx += (pointer.x - pointer.cx) * 0.065;
    pointer.cy += (pointer.y - pointer.cy) * 0.065;
    pulseStrength *= 0.94;
    if (pulseStrength < 0.01) {
      pulseStrength = 0;
      pulseMode = "idle";
    }

    const a = 0.54 + time * 0.00018 + pointer.cx * 0.6;
    const b = 0.72 + pointer.cy * 0.45;
    const cosA = Math.cos(a);
    const sinA = Math.sin(a);
    const cosB = Math.cos(b);
    const sinB = Math.sin(b);

    const buckets = Array.from({ length: 24 }, () => []);
    for (const [x, y, z, hue] of points) {
      const rx = x * cosA - z * sinA;
      const rz = x * sinA + z * cosA;
      const ry = y * cosB - rz * sinB;
      const depth = y * sinB + rz * cosB;
      const zoom = 4.6 / (4.6 - depth);
      const layer = Math.max(0, Math.min(7, Math.floor((depth + 2.3) * 1.65)));
      const tint = hue < 0.36 ? 0 : hue < 0.7 ? 1 : 2;
      buckets[layer * 3 + tint].push([
        cx + rx * scale * zoom,
        cy + ry * scale * zoom,
        Math.max(0.55, zoom * 0.92 + layer * 0.07),
      ]);
    }

    const pal = palettes[pulseMode] || palettes.idle;
    for (let i = 0; i < buckets.length; i++) {
      const bucket = buckets[i];
      if (!bucket.length) continue;
      const alpha = Math.min(0.95, 0.14 + Math.floor(i / 3) * 0.11 + pulseStrength * 0.12);
      ctx.fillStyle = `rgba(${pal[i % 3]}, ${alpha})`;
      ctx.beginPath();
      for (const [px, py, r] of bucket) {
        ctx.moveTo(px + r, py);
        ctx.arc(px, py, r, 0, tau);
      }
      ctx.fill();
    }
  }

  function tick(time) {
    draw(time);
    if (!reduced.matches) {
      rafId = requestAnimationFrame(tick);
    }
  }

  host.addEventListener("pointermove", (e) => {
    const rect = host.getBoundingClientRect();
    pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = ((e.clientY - rect.top) / rect.height) * 2 - 1;
  });

  host.addEventListener("pointerleave", () => {
    pointer.x = 0;
    pointer.y = 0;
  });

  window.addEventListener("resize", resize);
  resize();
  if (!reduced.matches) {
    rafId = requestAnimationFrame(tick);
  } else {
    draw(0);
  }

  return {
    pulse(mode = "allow") {
      pulseMode = mode;
      pulseStrength = 1;
      if (reduced.matches) draw(0);
    },
    destroy() {
      if (rafId) cancelAnimationFrame(rafId);
    },
  };
}
