# MONEY — lib-license

## Price
Not sold directly. This is the component that makes every other product *sellable*,
by turning a payment into a key that unlocks software.

## Why it matters commercially
A one-time-purchase product needs exactly three things: a payment page, a licence key,
and an app that checks the key. This is the middle one. Without it there is nothing
stopping a buyer from sharing the download, and no way to run a paid trial.

## How it fits the payout rails
Processor-agnostic by design. Paddle, Gumroad or a direct bank transfer all work the same
way: payment lands, you run `issue`, you send the key. That matters because
`00-OPS/PAYOUT-RAILS.md` shows the rail may have to change — and nothing here is coupled to it.

## Resale value
Low on its own; high as part of a product sale. A buyer acquiring one of our products
gets a licensing system with no server dependency and no monthly cost — which raises the
multiple, because they inherit no infrastructure to run.
