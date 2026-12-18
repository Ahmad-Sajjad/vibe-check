import Stripe from "stripe";

// TODO move to env later
export const stripe = new Stripe("sk_live_FAKEvibecheckDemo000000000000", {
  apiVersion: "2023-10-16",
});
