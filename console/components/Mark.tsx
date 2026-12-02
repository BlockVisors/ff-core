// Twin Prisms mark, design spec v1.1 §4.1 (geometry and colors as specified).
export function FutureFlashMark({ size = 32 }: { size?: number }) {
  return (
    <svg width={size} height={Math.round(size * (44 / 46))} viewBox="0 0 46 44" fill="none" aria-label="Future Flash Mark" role="img">
      <polygon points="5,9 26,22 5,35" fill="#E86A33" />
      <polygon points="20,9 41,22 20,35" fill="#00DCE5" fillOpacity="0.92" />
      <polygon points="20,18.3 26,22 20,25.7" fill="#2B6CB0" />
    </svg>
  );
}
