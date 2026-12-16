import { Eye, EyeOff } from "lucide-react";
import {
  cloneElement,
  createContext,
  isValidElement,
  useContext,
  useId,
  useRef,
  useState,
  type InputHTMLAttributes,
  type ReactElement,
  type ReactNode,
} from "react";

const FieldIdContext = createContext<string | undefined>(undefined);

export function useFieldId(explicitId?: string): string | undefined {
  const ctxId = useContext(FieldIdContext);
  return explicitId ?? ctxId;
}

const NATIVE_LABELABLE_TAGS = new Set(["input", "select", "textarea"]);

export function Field({
  label,
  htmlFor,
  full = false,
  children,
}: {
  label: string;
  htmlFor?: string;
  full?: boolean;
  children: ReactNode;
}) {
  const autoId = useId();
  const singleChild = isValidElement<{ id?: string }>(children) ? children : null;
  const controlId = htmlFor ?? singleChild?.props.id ?? autoId;

  let renderedChildren: ReactNode = children;
  if (
    singleChild &&
    typeof singleChild.type === "string" &&
    NATIVE_LABELABLE_TAGS.has(singleChild.type) &&
    !singleChild.props.id
  ) {
    renderedChildren = cloneElement(singleChild as ReactElement<{ id?: string }>, {
      id: controlId,
    });
  }

  return (
    <div className={`ui-field${full ? " is-full" : ""}`}>
      <label className="ui-field-label" htmlFor={controlId}>
        {label}
      </label>
      <FieldIdContext.Provider value={controlId}>{renderedChildren}</FieldIdContext.Provider>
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
  id,
  ...rest
}: TextInputProps) {
  const resolvedId = useFieldId(id);
  if (!leadingIcon) {
    return (
      <input
        id={resolvedId}
        className={`ui-input${mono ? " mono" : ""}${className ? ` ${className}` : ""}`}
        {...rest}
      />
    );
  }
  return (
    <div className={`ui-input-wrap${className ? ` ${className}` : ""}`}>
      <span className="ui-input-icon">{leadingIcon}</span>
      <input id={resolvedId} className={`ui-input-inner${mono ? " mono" : ""}`} {...rest} />
    </div>
  );
}

export function PasswordInput({
  className = "",
  id,
  ...rest
}: Omit<InputHTMLAttributes<HTMLInputElement>, "type">) {
  const resolvedId = useFieldId(id);
  const [shown, setShown] = useState(false);
  return (
    <div className={`ui-input-wrap ui-password-wrap${className ? ` ${className}` : ""}`}>
      <input
        id={resolvedId}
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
  const btnRefs = useRef<Array<HTMLButtonElement | null>>([]);
  return (
    <div
      role="tablist"
      data-testid={testId}
      className={`ui-segmented${fullWidth ? " is-full" : ""}`}
    >
      {options.map((opt, idx) => (
        <button
          key={opt.value}
          ref={(el) => {
            btnRefs.current[idx] = el;
          }}
          type="button"
          role="tab"
          aria-selected={value === opt.value}
          className={`ui-segment-item${value === opt.value ? " is-active" : ""}`}
          onClick={() => onChange(opt.value)}
          onKeyDown={(e) => {
            if (options.length <= 1) return;
            let nextIdx = -1;
            if (e.key === "ArrowRight") nextIdx = (idx + 1) % options.length;
            else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + options.length) % options.length;
            else if (e.key === "Home") nextIdx = 0;
            else if (e.key === "End") nextIdx = options.length - 1;
            if (nextIdx >= 0) {
              e.preventDefault();
              onChange(options[nextIdx].value);
              btnRefs.current[nextIdx]?.focus();
            }
          }}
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
  id,
  ariaLabel,
  testId,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  id?: string;
  ariaLabel?: string;
  testId?: string;
}) {
  const resolvedId = useFieldId(id);
  return (
    <button
      id={resolvedId}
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
