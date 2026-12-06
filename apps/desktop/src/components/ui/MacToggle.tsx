interface Props {
  checked: boolean;
  onChange: (next: boolean) => void;
  title?: string;
  ariaLabel?: string;
}

export function MacToggle({ checked, onChange, title, ariaLabel }: Props) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel ?? title}
      title={title}
      className={`mac-toggle ${checked ? "on" : ""}`}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!checked);
      }}
    />
  );
}
