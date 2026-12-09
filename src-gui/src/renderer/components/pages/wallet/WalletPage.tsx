import { Box } from "@mui/material";
import { Autorenew as AutorenewIcon } from "@mui/icons-material";
import { useAppDispatch, useAppSelector } from "store/hooks";
import WalletOverview from "./components/WalletOverview";
import WalletActionButtons from "./components/WalletActionButtons";
import ActionableMonospaceTextBox from "renderer/components/other/ActionableMonospaceTextBox";
import PromiseInvokeButton from "renderer/components/PromiseInvokeButton";
import { getNewBitcoinAddress } from "renderer/rpc";
import { setBitcoinAddress } from "store/features/bitcoinWalletSlice";
import { isContextWithBitcoinWallet } from "models/tauriModelExt";

export default function WalletPage() {
  const dispatch = useAppDispatch();
  const spendableBalance = useAppSelector(
    (state) => state.bitcoinWallet.spendableBalance,
  );
  const bitcoinAddress = useAppSelector((state) => state.bitcoinWallet.address);

  return (
    <Box
      sx={{
        maxWidth: 800,
        mx: "auto",
        display: "flex",
        flexDirection: "column",
        gap: 2,
        pb: 2,
      }}
    >
      <WalletOverview balance={spendableBalance} />
      {bitcoinAddress && (
        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            gap: 0.5,
          }}
        >
          <ActionableMonospaceTextBox
            content={bitcoinAddress}
            displayCopyIcon={true}
          />
          <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
            <PromiseInvokeButton
              variant="text"
              size="small"
              startIcon={<AutorenewIcon />}
              contextRequirement={isContextWithBitcoinWallet}
              onInvoke={getNewBitcoinAddress}
              onSuccess={(address) => {
                dispatch(setBitcoinAddress(address));
              }}
              displayErrorSnackbar
            >
              New address
            </PromiseInvokeButton>
          </Box>
        </Box>
      )}
      <WalletActionButtons />
    </Box>
  );
}
