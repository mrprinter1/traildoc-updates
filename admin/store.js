// Where the admin page keeps its list: the owner's own Firebase project (Firestore), behind Google sign-in.
// Only the owner's Google account can read or write it; that is enforced by Firebase itself
// (admin-web/firestore.rules), not by this page.
// Gives the page the same small interface it had before (db.doc(path).set/update/delete,
// db.collection(name).doc(), db.collection(name).onSnapshot), so the rest of the page did not change.
// Open the page with ?mock to try it with made-up data and no Firebase at all.
import { FIREBASE_CONFIG, OWNER_EMAIL } from "./config.js";

const FB = "https://www.gstatic.com/firebasejs/13.4.0/";  // Google's own copy, pinned

export async function connect(ui) {
  if (new URLSearchParams(location.search).has("mock")) return (await import("./mock.js")).connect(ui);
  const [{initializeApp}, A, F] = await Promise.all([import(FB + "firebase-app.js"), import(FB + "firebase-auth.js"), import(FB + "firebase-firestore.js")]);
  const app = initializeApp(FIREBASE_CONFIG), auth = A.getAuth(app), fs = F.getFirestore(app);
  const provider = new A.GoogleAuthProvider();
  provider.setCustomParameters({prompt: "select_account", login_hint: OWNER_EMAIL});
  const wrapDoc = ref => ({
    id: ref.id,
    set: d => F.setDoc(ref, d),
    update: d => F.updateDoc(ref, d),
    delete: () => F.deleteDoc(ref),
  });
  const db = {
    doc: path => wrapDoc(F.doc(fs, path)),
    collection: name => ({
      doc: id => wrapDoc(id ? F.doc(fs, name, id) : F.doc(F.collection(fs, name))),
      onSnapshot: (cb, err) => F.onSnapshot(F.collection(fs, name), {includeMetadataChanges: false}, cb, err),
    }),
  };
  return new Promise(resolve => {
    let done = false;
    A.onAuthStateChanged(auth, user => {
      if (user && user.email === OWNER_EMAIL && user.emailVerified) {
        if (!done) { done = true; resolve({db, user: user.email, signOut: () => A.signOut(auth).then(() => location.reload())}); }
        return;
      }
      if (user) A.signOut(auth);  // someone else's Google account: not let in (Firebase refuses it anyway)
      ui.signIn(user ? `החשבון ${user.email} לא מורשה. צריך להיכנס עם ${OWNER_EMAIL}.` : "",
        () => A.signInWithPopup(auth, provider).catch(e => ui.signIn(e.code === "auth/popup-closed-by-user" ? "" : "הכניסה לא הצליחה (" + e.code + "). נסה שוב.", null)));
    });
  });
}
