import { Eye, EyeOff } from "lucide-react";
import { useState, type InputHTMLAttributes, type ReactNode } from "react";

export function Field({
  label,
  full = false,
  children,
}: {
  label: string;
  full?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={`ui-field${full ? " is-full" : ""}`}>
      <label className="ui-field-label">{label}</label>
      {children}
    </div>
  );
}

export interface TextInputProps extends InputHTMLAttributes<HTMLInputElement> {
  mono?: boolean;
  leadingIcon?: ReactNode;
}

export function TextInput({
  mono = false,
  leadingIcon,
  className = "",
  ...rest
}: TextInputProps) {
  if (!leadingIcon) {
    return (
      <input
        className={`ui-input${mono ? " mono" : ""}${className ? ` ${className}` : ""}`}
        {...rest}
      />
    );
  }
  return (
    <div className={`ui-input-wrap${className ? ` ${className}` : ""}`}>
      <span className="ui-input-icon">{leadingIcon}</span>
      <input className={`ui-input-inner${mono ? " mono" : ""}`} {...rest} />
    </div>
  );
}

export function PasswordInput({
  className = "",
  ...rest
}: Omit<InputHTMLAttributes<HTMLInputElement>, "type">) {
  const [shown, setShown] = useState(false);
  return (
    <div className={`ui-input-wrap ui-password-wrap${className ? ` ${className}` : ""}`}>
      <input
        type={shown ? "text" : "password"}
        className="ui-input-inner"
        autoComplete="new-password"
        {...rest}
      />
      <button
        type="button"
        tabIndex={-1}
        className="ui-password-toggle"
        aria-label={shown ? "隐藏密码" : "显示密码"}
        onClick={() => setShown((v) => !v)}
      >
        {shown ? <EyeOff size={13} /> : <Eye size={13} />}
      </button>
    </div>
  );
}

export interface SegmentOption<T extends string> {
  value: T;
  label: string;
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  fullWidth = false,
  testId,
}: {
  value: T;
  options: Array<SegmentOption<T>>;
  onChange: (value: T) => void;
  fullWidth?: boolean;
  testId?: string;
}) {
  return (
    <div
      role="tablist"
      data-testid={testId}
      className={`ui-segmented${fullWidth ? " is-full" : ""}`}
    >
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="tab"
          aria-selected={value === opt.value}
          className={`ui-segment-item${value === opt.value ? " is-active" : ""}`}
          onClick={() => onChange(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  disabled = false,
  ariaLabel,
  testId,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
  testId?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      data-testid={testId}
      disabled={disabled}
      className={`ui-switch${checked ? " is-on" : ""}`}
      onClick={() => onChange(!checked)}
    />
  );
}

export const ACCENT_COLORS: Record<string, string> = {
  blue: "#7aa2f7",
  green: "#9ece6a",
  amber: "#e0af68",
  purple: "#bb9af7",
  cyan: "#7dcfff",
  red: "#f7768e",
};

export function ColorPicker({
  value,
  onChange,
}: {
  value: string;
  onChange: (color: string) => void;
}) {
  return (
    <div className="ui-color-picker">
      {Object.entries(ACCENT_COLORS).map(([key, hex]) => (
        <button
          key={key}
          type="button"
          aria-label={key}
          className={`ui-color-swatch${value === key ? " is-selected" : ""}`}
          style={{ background: hex }}
          onClick={() => onChange(key)}
        />
      ))}
    </div>
  );
}
