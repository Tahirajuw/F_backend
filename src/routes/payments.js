// FortifyLens — Payment Routes
// POST /api/payments/create-checkout-session       — org plan
// POST /api/payments/create-individual-checkout    — individual plan
// GET  /api/payments/verify/:sessionId             — success page check
// POST /api/payments/webhook                       — Stripe webhook

const express = require('express');
const router  = express.Router();
const { db }  = require('../../config/firebase');
const { verifyToken } = require('../middleware/auth');
const { FieldValue } = require('firebase-admin/firestore');

const FRONTEND = process.env.FRONTEND_URL || 'http://localhost:8443';
const BACKEND_SELF = process.env.BACKEND_SELF_URL || 'http://localhost:5001';
const STRIPE_SK = process.env.STRIPE_SECRET_KEY;
const WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;

// ── Org plan checkout ────────────────────────────────────────
router.post('/create-checkout-session', verifyToken, async (req, res) => {
  try {
    const { planName } = req.body;
    const orgId  = req.user.orgId;
    const userId = req.user.uid;

    if (!orgId) return res.status(400).json({ error: 'No organization found for this account' });

    const PRICES = { Starter: 50000, Business: 100000 }; // PKR in paisa
    const price = PRICES[planName];
    if (!price) return res.status(400).json({ error: 'Invalid plan. Use Starter or Business.' });

    const Stripe = require('stripe');
    const stripe = Stripe(STRIPE_SK);

    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      mode: 'subscription',
      customer_email: req.user.email,
      line_items: [{
        price_data: {
          currency: 'pkr',
          product_data: { name: `FortifyLens ${planName} Plan (Organization)` },
          unit_amount: price,
          recurring: { interval: 'month' },
        },
        quantity: 1,
      }],
      metadata: { orgId, userId, planName, type: 'org' },
      success_url: `${BACKEND_SELF}/api/payments/success-page?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url:  `${BACKEND_SELF}/api/payments/cancel-page`,
    });

    // record pending
    await db.collection('payments').doc(session.id).set({
      orgId, userId, planName, type: 'org',
      stripeSessionId: session.id, status: 'pending',
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ success: true, checkoutUrl: session.url });
  } catch (err) {
    console.error('Org checkout error:', err);
    res.status(500).json({ error: 'Failed to create checkout session' });
  }
});

// ── Individual plan checkout ─────────────────────────────────
router.post('/create-individual-checkout', verifyToken, async (req, res) => {
  try {
    const userId = req.user.uid;
    const Stripe = require('stripe');
    const stripe = Stripe(STRIPE_SK);

    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      mode: 'subscription',
      customer_email: req.user.email,
      line_items: [{
        price_data: {
          currency: 'pkr',
          product_data: { name: 'FortifyLens Individual Plan' },
          unit_amount: 30000, // Rs. 300 in paisa
          recurring: { interval: 'month' },
        },
        quantity: 1,
      }],
      metadata: { userId, planName: 'Individual', type: 'individual' },
      success_url: `${BACKEND_SELF}/api/payments/success-page?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url:  `${BACKEND_SELF}/api/payments/cancel-page`,
    });

    await db.collection('payments').doc(session.id).set({
      userId, planName: 'Individual', type: 'individual',
      stripeSessionId: session.id, status: 'pending',
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ success: true, checkoutUrl: session.url });
  } catch (err) {
    console.error('Individual checkout error:', err);
    res.status(500).json({ error: 'Failed to create checkout session' });
  }
});

// ── Verify session (success page) ───────────────────────────
router.get('/verify/:sessionId', verifyToken, async (req, res) => {
  try {
    const Stripe = require('stripe');
    const stripe = Stripe(STRIPE_SK);
    const session = await stripe.checkout.sessions.retrieve(req.params.sessionId);
    res.json({
      success: true,
      paymentStatus: session.payment_status,
      planName: session.metadata?.planName,
      type: session.metadata?.type || 'org',
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to verify payment' });
  }
});

// ── Webhook ──────────────────────────────────────────────────
// IMPORTANT: must be mounted BEFORE express.json() in server/index.js
// app.use('/api/payments/webhook', express.raw({ type: 'application/json' }))
router.post('/webhook', async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    const Stripe = require('stripe');
    const stripe = Stripe(STRIPE_SK);
    event = stripe.webhooks.constructEvent(req.body, sig, WEBHOOK_SECRET);
  } catch (err) {
    console.error('Webhook sig failed:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const { orgId, userId, planName, type } = session.metadata || {};

    // Idempotency guard
    const ref = db.collection('payments').doc(session.id);
    const doc = await ref.get();
    if (doc.exists && doc.data().status === 'paid') {
      return res.json({ received: true });
    }

    // Mark payment paid
    await ref.set({
      status: 'paid',
      stripePaymentIntent: session.payment_intent || null,
      amountTotal: session.amount_total,
      paidAt: FieldValue.serverTimestamp(),
    }, { merge: true });

    // Activate subscription on correct Firestore path
    if (type === 'individual' && userId) {
      await db.collection('users').doc(userId).update({
        planStatus: 'active',
        currentPlan: planName || 'Individual',
        planActivatedAt: FieldValue.serverTimestamp(),
      });
      console.log(`[payments] Individual activated: ${userId}`);
    } else if (orgId) {
      await db.collection('organizations').doc(orgId).update({
        planStatus: 'active',
        currentPlan: planName,
        planActivatedAt: FieldValue.serverTimestamp(),
      });
      console.log(`[payments] Org activated: ${orgId} plan=${planName}`);
    }
  }

  res.json({ received: true });
});

// ── Success / Cancel landing pages ─────────────────────────────
// The mobile app has no URL router (it's screen-state based, not
// route based), so Stripe can't redirect into a "page" inside it
// the way it would on the web app. These simple pages are what the
// browser tab shows right after payment — the person then switches
// back to the FortifyLens app tab, where SubscriptionScreen re-fetches
// their plan status automatically.
router.get('/success-page', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html><head><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Payment successful — FortifyLens</title>
    <style>
      body { font-family: -apple-system, sans-serif; background: #0A0E1A; color: #fff; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; text-align: center; padding: 24px; }
      .card { max-width: 360px; }
      h1 { color: #22C55E; font-size: 20px; }
      p { color: #94A3B8; font-size: 14px; line-height: 1.5; margin-bottom: 24px; }
      a.btn { display: inline-block; background: #00D4FF; color: #0A0E1A; font-weight: 700; text-decoration: none; padding: 14px 28px; border-radius: 10px; font-size: 15px; }
    </style></head>
    <body>
      <div class="card">
        <h1>✓ Payment successful</h1>
        <p>Your subscription is being activated.</p>
        <a class="btn" href="${FRONTEND}">Go to Dashboard</a>
      </div>
    </body></html>
  `);
});

router.get('/cancel-page', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html><head><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Payment cancelled — FortifyLens</title>
    <style>
      body { font-family: -apple-system, sans-serif; background: #0A0E1A; color: #fff; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; text-align: center; padding: 24px; }
      .card { max-width: 360px; }
      h1 { color: #94A3B8; font-size: 20px; }
      p { color: #94A3B8; font-size: 14px; line-height: 1.5; }
    </style></head>
    <body>
      <div class="card">
        <h1>Payment cancelled</h1>
        <p>No charge was made. You can close this tab and return to the FortifyLens app.</p>
      </div>
    </body></html>
  `);
});

module.exports = router;