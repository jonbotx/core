import TextField, { TextFieldProps } from "@mui/material/TextField";

type BitcoinFeeRateTextFieldProps = {
  /// The fixed fee rate in sat/vB, or null to estimate the rate automatically.
  feeRate: number | null;
  onFeeRateChange: (feeRate: number | null) => void;
};

/// A whole, positive number of satoshis per virtual byte.
const VALID_RATE = /^[1-9][0-9]*$/;

/// A manual Bitcoin fee rate in satoshis per virtual byte.
///
/// An empty field means "estimate the rate automatically", which is the default.
/// Anything that is not a whole positive number is ignored as it is typed, so
/// the committed value is always a valid rate or `null`.
export default function BitcoinFeeRateTextField({
  feeRate,
  onFeeRateChange,
  helperText,
  ...props
}: BitcoinFeeRateTextFieldProps & TextFieldProps) {
  function onChange(raw: string) {
    const next = raw.trim();
    if (next === "") {
      onFeeRateChange(null);
    } else if (VALID_RATE.test(next)) {
      onFeeRateChange(Number(next));
    }
  }

  return (
    <TextField
      value={feeRate == null ? "" : String(feeRate)}
      onChange={(e) => onChange(e.target.value)}
      helperText={helperText}
      label="Bitcoin fee rate"
      placeholder="Automatic"
      variant="outlined"
      slotProps={{
        inputLabel: { shrink: true },
        htmlInput: { inputMode: "numeric", pattern: "[0-9]*" },
      }}
      {...props}
    />
  );
}
