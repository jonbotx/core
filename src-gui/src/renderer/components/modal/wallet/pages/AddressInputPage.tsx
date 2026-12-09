import { Box, DialogContentText } from "@mui/material";
import BitcoinAddressTextField from "../../../inputs/BitcoinAddressTextField";
import BitcoinFeeRateTextField from "../../../inputs/BitcoinFeeRateTextField";

export default function AddressInputPage({
  withdrawAddress,
  setWithdrawAddress,
  setWithdrawAddressValid,
  feeRate,
  setFeeRate,
}: {
  withdrawAddress: string;
  setWithdrawAddress: (address: string) => void;
  setWithdrawAddressValid: (valid: boolean) => void;
  feeRate: number | null;
  setFeeRate: (feeRate: number | null) => void;
}) {
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <DialogContentText>
        To withdraw the Bitcoin inside the internal wallet, please enter an
        address. All funds (the entire spendable balance) will be sent to that address.
      </DialogContentText>

      <BitcoinAddressTextField
        address={withdrawAddress}
        onAddressChange={setWithdrawAddress}
        onAddressValidityChange={setWithdrawAddressValid}
        helperText="All Bitcoin of the internal wallet will be transferred to this address"
        allowEmpty={false}
        allowTaproot
        fullWidth
      />

      <BitcoinFeeRateTextField
        feeRate={feeRate}
        onFeeRateChange={setFeeRate}
        helperText="sat/vB for the withdrawal. Leave empty to estimate automatically."
        fullWidth
      />
    </Box>
  );
}
