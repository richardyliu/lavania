/**
 * Shared visual palette for the localhost model viewer and constellation card.
 *
 * Uses neutral macOS Dark Mode graphite surfaces paired with restrained
 * system semantic accents for legible, native-feeling spatial inspection.
 */
export const MODEL_PALETTE = Object.freeze({
  canvas: "#1c1c1e",
  surface: "#262629",
  surfaceRaised: "#2f2f33",
  text: "#f5f5f7",
  muted: "#b0b0b6",
  dim: "#98989f",
  point: "#5ac8b0",
  line: "#c29b61",
  lineUi: "#d4ae72",
  face: "#bf8ce8",
  volume: "#6ea8fe",
  root: "#ff6961",
  focus: "#0a84ff",
  entity: "#8e8e93",
  guide: "#48484a",
  guideUi: "#98989f",
  relation: "#5ac88a",
  historical: "#636366",
  success: "#30d158",
  warning: "#ffd60a",
  error: "#ff453a",
});

function colorNumber(value) {
  return Number.parseInt(value.slice(1), 16);
}

export const MODEL_COLORS = Object.freeze({
  points: colorNumber(MODEL_PALETTE.point),
  lines: colorNumber(MODEL_PALETTE.line),
  faces: colorNumber(MODEL_PALETTE.face),
  volumes: colorNumber(MODEL_PALETTE.volume),
  root: colorNumber(MODEL_PALETTE.root),
  focus: colorNumber(MODEL_PALETTE.focus),
  context: colorNumber(MODEL_PALETTE.entity),
  hierarchy: colorNumber(MODEL_PALETTE.guide),
  relation: colorNumber(MODEL_PALETTE.relation),
  historical: colorNumber(MODEL_PALETTE.historical),
  canvas: colorNumber(MODEL_PALETTE.canvas),
  text: colorNumber(MODEL_PALETTE.text),
});

export function colorWithAlpha(value, alpha) {
  const number = colorNumber(value);
  const red = (number >> 16) & 255;
  const green = (number >> 8) & 255;
  const blue = number & 255;
  const safeAlpha = Math.max(0, Math.min(1, Number(alpha) || 0));
  return `rgba(${red}, ${green}, ${blue}, ${safeAlpha})`;
}
