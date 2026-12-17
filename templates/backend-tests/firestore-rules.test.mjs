// Firestore Security Rules tests written by backend_lab.py (OWASP security skill).
// Runs against the LOCAL Firestore emulator only (project __PROJECT_ID__). Edit freely: add your own cases.
//
//   FIRESTORE_EMULATOR_HOST=127.0.0.1:__PORT__ node --test rules.test.mjs
//
// Deny tests are security assertions: a failure is a finding (or a collection that is meant to be public,
// which you then confirm). "owner can read" is informational: it only checks the seeded document shape.
import { test, before, after } from 'node:test';
import { readFileSync } from 'node:fs';
import {
  initializeTestEnvironment, assertFails, assertSucceeds,
} from '@firebase/rules-unit-testing';
import { doc, getDoc, setDoc, deleteDoc, collection, getDocs } from 'firebase/firestore';

const COLLECTIONS = __COLLECTIONS__;
const OWNER = 'lab-owner-uid';
const OTHER = 'lab-other-uid';
let env;

before(async () => {
  env = await initializeTestEnvironment({
    projectId: '__PROJECT_ID__',
    firestore: {
      rules: readFileSync(new URL('__RULES_PATH__', import.meta.url), 'utf8'),
      host: '127.0.0.1',
      port: __PORT__,
    },
  });
});

after(async () => { await env?.cleanup(); });

async function seed(col) {
  await env.clearFirestore();
  await env.withSecurityRulesDisabled(async (ctx) => {
    // Common owner field names; rules usually check one of them or the document id.
    await setDoc(doc(ctx.firestore(), col, OWNER), {
      ownerId: OWNER, userId: OWNER, uid: OWNER, createdBy: OWNER, authorId: OWNER, name: 'lab seed',
    });
  });
}

for (const col of COLLECTIONS) {
  test(`${col}: signed-out user cannot read a user's document`, async () => {
    await seed(col);
    await assertFails(getDoc(doc(env.unauthenticatedContext().firestore(), col, OWNER)));
  });

  test(`${col}: signed-out user cannot create documents`, async () => {
    await seed(col);
    await assertFails(setDoc(doc(env.unauthenticatedContext().firestore(), col, 'lab-new'), { name: 'x' }));
  });

  test(`${col}: another user cannot read the owner's document`, async () => {
    await seed(col);
    await assertFails(getDoc(doc(env.authenticatedContext(OTHER).firestore(), col, OWNER)));
  });

  test(`${col}: another user cannot overwrite the owner's document`, async () => {
    await seed(col);
    const db = env.authenticatedContext(OTHER).firestore();
    await assertFails(setDoc(doc(db, col, OWNER), { ownerId: OTHER, userId: OTHER, uid: OTHER, name: 'taken' }));
  });

  test(`${col}: another user cannot delete the owner's document`, async () => {
    await seed(col);
    await assertFails(deleteDoc(doc(env.authenticatedContext(OTHER).firestore(), col, OWNER)));
  });

  test(`${col}: another user cannot list the whole collection`, async () => {
    await seed(col);
    await assertFails(getDocs(collection(env.authenticatedContext(OTHER).firestore(), col)));
  });

  test(`${col}: owner can read their own document (informational)`, async (t) => {
    await seed(col);
    try {
      await assertSucceeds(getDoc(doc(env.authenticatedContext(OWNER).firestore(), col, OWNER)));
    } catch {
      t.diagnostic(`owner read denied in ${col}: the rule may key on another field; adjust seed() for this collection`);
    }
  });
}
