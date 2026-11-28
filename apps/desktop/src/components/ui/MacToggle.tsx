interface Props {
  checked: boolean;
  onChange: (next: boolean) => void;
  title?: string;
}

export function MacToggle({ checked, onChange, title }: Props) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      title={title}
      className={`mac-toggle ${checked ? "on" : ""}`}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!checked);
      }}
    />
  );
}
