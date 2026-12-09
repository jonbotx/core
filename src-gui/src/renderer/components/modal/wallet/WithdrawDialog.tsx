import { Button, Dialog, DialogActions } from "@mui/material";
import { useState } from "react";
import PromiseInvokeButton from "renderer/components/PromiseInvokeButton";
import { sweepBtc } from "renderer/rpc";
import DialogHeader from "../DialogHeader";
import AddressInputPage from "./pages/AddressInputPage";
import BtcTxInMempoolPageContent from "./pages/BitcoinWithdrawTxInMempoolPage";
import WithdrawDialogContent from "./WithdrawDialogContent";
import { isContextWithBitcoinWallet } from "models/tauriModelExt";
import { useAppDispatch, useAppSelector } from "store/hooks";
import { setBitcoinFeeRate } from "store/features/settingsSlice";

export default function WithdrawDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const dispatch = useAppDispatch();
  const bitcoinFeeRate = useAppSelector(
    (state) => state.settings.bitcoinFeeRate,
  );
  const [pending, setPending] = useState(false);
  const [withdrawTxId, setWithdrawTxId] = useState<string | null>(null);
  const [withdrawAddressValid, setWithdrawAddressValid] = useState(false);
  const [withdrawAddress, setWithdrawAddress] = useState<string>("");

  const haveFundsBeenWithdrawn = withdrawTxId !== null;

  function onCancel() {
    if (!pending) {
      setWithdrawTxId(null);
      setWithdrawAddress("");
      onClose();
    }
  }

  return (
    <Dialog open={open} onClose={onCancel} maxWidth="sm" fullWidth>
      <DialogHeader title="Withdraw Bitcoin" />
      <WithdrawDialogContent isPending={pending} withdrawTxId={withdrawTxId}>
        {haveFundsBeenWithdrawn ? (
          <BtcTxInMempoolPageContent withdrawTxId={withdrawTxId} />
        ) : (
          <AddressInputPage
            setWithdrawAddress={setWithdrawAddress}
            withdrawAddress={withdrawAddress}
            setWithdrawAddressValid={setWithdrawAddressValid}
            feeRate={bitcoinFeeRate}
            setFeeRate={(rate) => dispatch(setBitcoinFeeRate(rate))}
          />
        )}
      </WithdrawDialogContent>
      <DialogActions>
        <Button
          onClick={onCancel}
          color="primary"
          disabled={pending}
          variant={haveFundsBeenWithdrawn ? "contained" : "text"}
        >
          {haveFundsBeenWithdrawn ? "Done" : "Close"}
        </Button>
        {!haveFundsBeenWithdrawn && (
          <PromiseInvokeButton
            displayErrorSnackbar
            variant="contained"
            color="primary"
            disabled={!withdrawAddressValid}
            onInvoke={() => sweepBtc(withdrawAddress)}
            onPendingChange={setPending}
            onSuccess={setWithdrawTxId}
            contextRequirement={isContextWithBitcoinWallet}
          >
            Withdraw
          </PromiseInvokeButton>
        )}
      </DialogActions>
    </Dialog>
  );
}
