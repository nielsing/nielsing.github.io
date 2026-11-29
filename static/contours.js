const canvas = document.getElementById("contours");
const context = canvas.getContext("2d");
if (context) drawLandscape();

function drawLandscape() {
  const control = document.getElementById("contour-motion");
  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const palette = getComputedStyle(document.documentElement);
  const blue = palette.getPropertyValue("--blue").trim();
  const mauve = palette.getPropertyValue("--mauve").trim();
  let width, height, columns, rows, cell, stepY, heights, leftShift;
  let phase = 0;
  let timer;
  let paused = false;

  function resize() {
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    syncMotion();
    if (!width || !height) return;
    // Move the left landscape and its fade together, relative to the available margin.
    leftShift = Math.min(96, Math.round(document.body.getBoundingClientRect().left * .30));
    canvas.style.setProperty("--left-contour-shift", `${leftShift}px`);
    const scale = Math.min(devicePixelRatio, 2);
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    context.setTransform(scale, 0, 0, scale, 0, 0);
    cell = Math.max(8, width / 180, height / 140);
    stepY = cell * 1.4;
    columns = Math.ceil(width / cell) + 1;
    rows = Math.ceil(height / stepY) + 1;
    heights = new Float32Array(rows * columns);
    context.font = `${cell * 1.35}px monospace`;
    context.textAlign = "center";
    context.textBaseline = "middle";
    paint();
  }

  function hill(x, y) {
    return Math.exp(-x * x - y * y);
  }

  function paint() {
    const unit = Math.max(185, Math.min(width, height) * .44);
    const w = width / unit, h = height / unit;
    for (let row = 0; row < rows; row++) {
      const y = row * stepY / unit;
      const bend = .17 * Math.sin(3.5 * y + phase);
      for (let col = 0; col < columns; col++) {
        const x = col * cell / unit;
        const u = x + bend + .065 * Math.cos(6 * y - 2 * x - phase);
        const v = y + .15 * Math.sin(3 * x - phase) + .06 * Math.cos(5 * x + y);
        heights[row * columns + col] =
          hill((u - .10 * w) * 1.65, (v - .38 * h) * 1.1) +
          .75 * hill((u - .35 * w) * 1.6, (v - 1.02 * h) * 2) +
          hill((u - .96 * w) * 1.4, (v - .70 * h) * 1.05) +
          .7 * hill((u - .84 * w) * 1.9, (v + .04 * h) * 2.3);
      }
    }

    context.clearRect(0, 0, width, height);
    for (let row = 0; row < rows - 1; row++) {
      for (let col = 0; col < columns - 1; col++) {
        const index = row * columns + col;
        const z = heights[index];
        const level = Math.round(z / .14);
        if (level === 0) continue;
        // The slope gives both the distance to a contour and its stroke direction.
        const dx = heights[index + 1] - z;
        const dy = heights[index + columns] - z;
        const distance = Math.abs(z - level * .14) / (Math.hypot(dx, dy) || 1e-6);
        if (distance >= .85) continue;
        let glyph = ".";
        if (distance < .5) {
          if (Math.abs(dx) < .45 * Math.abs(dy)) glyph = "-";
          else if (Math.abs(dy) < .45 * Math.abs(dx)) glyph = "|";
          else glyph = dx * dy > 0 ? "/" : "\\";
        }
        context.fillStyle = level % 3 === 0 ? mauve : blue;
        context.globalAlpha = (.85 - distance) * .54;
        const x = (col + .5) * cell;
        context.fillText(glyph, x < width / 2 ? x - leftShift : x, (row + .5) * stepY);
      }
    }
  }

  function syncMotion() {
    clearInterval(timer);
    control.hidden = !width || !height || reducedMotion.matches;
    control.textContent = paused ? "Resume motion" : "Pause motion";
    if (!paused && !control.hidden && !document.hidden) {
      timer = setInterval(() => {
        phase += .01;
        paint();
      }, 125);
    }
  }

  control.addEventListener("click", () => {
    paused = !paused;
    syncMotion();
  });
  new ResizeObserver(resize).observe(canvas);
  reducedMotion.addEventListener("change", syncMotion);
  document.addEventListener("visibilitychange", syncMotion);
  resize();
}
