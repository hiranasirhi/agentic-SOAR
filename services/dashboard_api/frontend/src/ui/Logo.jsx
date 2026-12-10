// The one place the PROTEGO logo is referenced. The artwork is used exactly as
// supplied (static/brand/protego-logo.png, transparent, navy + teal). It sits
// on a white circular plate so the navy lettering stays legible on the dark
// theme; the image itself is never recoloured, cropped or stretched.
export const LOGO_SRC = '/static/brand/protego-logo.png';

export function Logo({ size = 32, label = '', className = '' }) {
  return <span className={`logo-plate ${className}`} style={{ width: size, height: size }} role={label ? 'img' : undefined} aria-label={label || undefined} aria-hidden={label ? undefined : true}>
    <img src={LOGO_SRC} alt="" width={size} height={size} decoding="async" />
  </span>;
}
