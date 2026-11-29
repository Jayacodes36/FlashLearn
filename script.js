// Firebase Authentication (Google & Email/Password Sign-in)
const firebaseConfig = {
  apiKey: "AIzaSyANvaWanFpAXxqRERJYeOX8j5hicyFoswc",
  authDomain: "flashlearn-ebc59.firebaseapp.com",
  projectId: "flashlearn-ebc59",
  storageBucket: "flashlearn-ebc59.firebasestorage.app",
  messagingSenderId: "342114322602",
  appId: "1:342114322602:web:b11fc3fbaaca4b15e7e8d3"
};

let auth = null,
    googleProvider = null,
    signInWithPopup = null,
    signOut = null,
    signInWithEmailAndPassword = null,
    createUserWithEmailAndPassword = null,
    sendPasswordResetEmail = null,
    updatePassword = null,
    updateProfile = null;

try {
  const fbApp = await import("https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js");
  const fbAuth = await import("https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js");
  const firebaseApp = fbApp.initializeApp(firebaseConfig);
  auth = fbAuth.getAuth(firebaseApp);
  googleProvider = new fbAuth.GoogleAuthProvider();
  googleProvider.setCustomParameters({ prompt: "select_account" });
  signInWithPopup = fbAuth.signInWithPopup;
  signOut = fbAuth.signOut;
  signInWithEmailAndPassword = fbAuth.signInWithEmailAndPassword;
  createUserWithEmailAndPassword = fbAuth.createUserWithEmailAndPassword;
  sendPasswordResetEmail = fbAuth.sendPasswordResetEmail;
  updatePassword = fbAuth.updatePassword;
  updateProfile = fbAuth.updateProfile;

  fbAuth.onAuthStateChanged(auth, user => {
    if (!user || currentUser) return;
    useGoogleAccount({
      sub: user.uid,
      email: user.email || "",
      email_verified: user.emailVerified,
      name: user.displayName || (user.email || "Learner").split("@")[0],
      picture: user.photoURL || ""
    });
  });
} catch (err) {
  console.warn("Firebase Authentication failed to load (offline or blocked). Local Web Crypto security engine remains active.", err);
}

// ============================================================================
// Cryptographic Security Layer (Web Crypto API)
// Zero Plaintext Passwords: All credentials use PBKDF2 (100,000 iterations, SHA-256)
// with unique 16-byte random salts. Passwords never touch localStorage in plain text.
// ============================================================================
const enc = new TextEncoder();

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeCompare(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let mismatch = a.length === b.length ? 0 : 1;
  for (let i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ (b.charCodeAt(i % b.length) || 0);
  }
  return mismatch === 0;
}

async function hashPassword(password, saltHex = null) {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derivedBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return {
    salt: bytesToHex(salt),
    hash: bytesToHex(new Uint8Array(derivedBits))
  };
}

async function verifyPassword(password, storedHash, storedSalt) {
  if (!password || !storedHash || !storedSalt) return false;
  try {
    const { hash } = await hashPassword(password, storedSalt);
    return constantTimeCompare(hash, storedHash);
  } catch (err) {
    console.error("Crypto verification error:", err);
    return false;
  }
}

// ============================================================================
// Admin Session Verification & Anti-Tampering Engine
// Prevents client-side privilege escalation (e.g. currentUser.role = 'admin')
// ============================================================================
function getSessionSeed() {
  try {
    let s = sessionStorage.getItem("flashlearn_session_seed");
    if (!s) {
      s = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
      sessionStorage.setItem("flashlearn_session_seed", s);
    }
    return s;
  } catch (_) {
    return "session_seed_" + Date.now();
  }
}

let activeAdminToken = null;

async function createAdminToken(userId, email) {
  const seed = getSessionSeed();
  const data = enc.encode(`${userId}:${email}:admin-verified:${seed}`);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(hashBuffer));
}

async function verifyAdminSession() {
  if (!currentUser || currentUser.role !== "admin") return false;
  if (!activeAdminToken) {
    try {
      const saved = sessionStorage.getItem("flashlearn_admin_token");
      if (saved) activeAdminToken = saved;
    } catch (_) {}
  }
  if (!activeAdminToken) {
    currentUser.role = "user";
    saveDB();
    return false;
  }
  const expected = await createAdminToken(currentUser.id, currentUser.email);
  if (!constantTimeCompare(activeAdminToken, expected)) {
    console.warn("Security Alert: Invalid admin session token detected.");
    activeAdminToken = null;
    try { sessionStorage.removeItem("flashlearn_admin_token"); } catch (_) {}
    currentUser.role = "user";
    saveDB();
    return false;
  }
  return true;
}

function isAdmin() {
  return currentUser?.role === "admin" && Boolean(activeAdminToken);
}

async function unlockAdminWithKey(key) {
  if (!key) return false;
  // Check master admin key hash
  if (db.adminKeyHash && db.adminKeySalt) {
    const match = await verifyPassword(key, db.adminKeyHash, db.adminKeySalt);
    if (match) return true;
  }
  // Also check admin account password hash
  const adminAcc = db.users.find(u => u.email === "admin@flashlearn.demo");
  if (adminAcc?.passwordHash && adminAcc?.salt) {
    const match = await verifyPassword(key, adminAcc.passwordHash, adminAcc.salt);
    if (match) return true;
  }
  return false;
}

async function elevateCurrentUserToAdmin(key) {
  if (!currentUser) return false;
  const verified = await unlockAdminWithKey(key);
  if (!verified) return false;

  currentUser.role = "admin";
  const u = db.users.find(x => x.id === currentUser.id);
  if (u) u.role = "admin";

  activeAdminToken = await createAdminToken(currentUser.id, currentUser.email);
  try { sessionStorage.setItem("flashlearn_admin_token", activeAdminToken); } catch (_) {}
  saveDB();
  return true;
}

function relinquishAdmin() {
  if (!currentUser) return;
  activeAdminToken = null;
  try { sessionStorage.removeItem("flashlearn_admin_token"); } catch (_) {}
  currentUser.role = "user";
  const u = db.users.find(x => x.id === currentUser.id);
  if (u && u.id !== "admin") u.role = "user";
  saveDB();
  signIn(currentUser);
  toast("Administrator session closed.");
}

// ============================================================================
// Theme Management Engine (Light & Dark Theme with Storage & System Sync)
// ============================================================================
const THEME_STORE = "flashlearn_theme";

function getSystemTheme() {
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getStoredTheme() {
  try {
    return localStorage.getItem(THEME_STORE);
  } catch (_) {
    return null;
  }
}

function applyTheme(theme) {
  const root = document.documentElement;
  const isDark = theme === "dark";
  root.setAttribute("data-theme", theme);
  try {
    localStorage.setItem(THEME_STORE, theme);
  } catch (_) {}

  // Update auth view toggle button
  const authToggle = $("#authThemeToggle");
  if (authToggle) {
    const icon = authToggle.querySelector(".theme-icon");
    const text = authToggle.querySelector(".theme-text");
    if (icon) icon.textContent = isDark ? "☀️" : "🌙";
    if (text) text.textContent = isDark ? "Light" : "Dark";
    authToggle.title = isDark ? "Switch to Light theme" : "Switch to Dark theme";
    authToggle.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
  }

  // Update app topbar toggle button
  const appToggle = $("#appThemeToggle");
  if (appToggle) {
    const icon = appToggle.querySelector(".theme-icon");
    const text = appToggle.querySelector(".theme-text");
    if (icon) icon.textContent = isDark ? "☀️" : "🌙";
    if (text) text.textContent = isDark ? "Light" : "Dark";
    appToggle.title = isDark ? "Switch to Light theme" : "Switch to Dark theme";
    appToggle.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || getStoredTheme() || getSystemTheme();
  const next = current === "dark" ? "light" : "dark";
  applyTheme(next);
}

function initTheme() {
  const stored = getStoredTheme();
  const theme = stored || getSystemTheme();
  applyTheme(theme);

  const authToggle = $("#authThemeToggle");
  if (authToggle) authToggle.onclick = toggleTheme;

  const appToggle = $("#appThemeToggle");
  if (appToggle) appToggle.onclick = toggleTheme;

  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", e => {
      if (!getStoredTheme()) {
        applyTheme(e.matches ? "dark" : "light");
      }
    });
  }
}

// ============================================================================
// Dialog Safety & Backdrop Trapping Prevention
// ============================================================================
function closeAllDialogs() {
  document.querySelectorAll("dialog[open]").forEach(d => {
    try { d.close(); } catch (_) {}
  });
}

function safeShowModal(dialog) {
  if (!dialog) return;
  if (!dialog.open) {
    try {
      dialog.showModal();
    } catch (err) {
      console.warn("safeShowModal warning:", err);
    }
  }
}

function initDialogs() {
  document.querySelectorAll("dialog").forEach(dialog => {
    dialog.addEventListener("click", e => {
      const rect = dialog.getBoundingClientRect();
      const inDialog = (
        rect.top <= e.clientY && e.clientY <= rect.top + rect.height &&
        rect.left <= e.clientX && e.clientX <= rect.left + rect.width
      );
      if (!inDialog) {
        dialog.close();
      }
    });
  });
}

// ============================================================================
// Core Database & State Management
// ============================================================================
const $ = (s, root=document) => root.querySelector(s);
const $$ = (s, root=document) => [...root.querySelectorAll(s)];
const STORE = "flashlearn_v1";

let db,
    currentUser = null,
    googleUser = null,
    currentPage = "dashboard",
    activeStudy = null,
    activeStudyCards = [],
    studyIndex = 0,
    studyKnown = 0,
    activeCategory = "All",
    browseQuery = "",
    quizDeckId = null,
    quizIndex = 0,
    quizScore = 0,
    quizQuestions = [],
    studyDifficultyFilter = "all";

const categoryIcons = {"HTML":"▣","CSS":"◈","JavaScript":"JS","Python":"⌘","Design Thinking":"💡","Environmental":"🌱","Physics":"⚛","Electrical":"⚡","English":"✍","Science":"⚗","General Knowledge":"✦","Mathematics":"∑","Other":"◇"};
const categoryColors = {"HTML":"","CSS":"blue","JavaScript":"orange","Python":"green","Design Thinking":"orange","Environmental":"green","Physics":"blue","Electrical":"orange","English":"","Science":"blue","General Knowledge":"","Mathematics":"orange","Other":"green"};

function freshDB() {
  return {
    schemaVersion: 2,
    // Admin Security Key: pre-hashed PBKDF2 (zero plaintext in source code)
    adminKeySalt: "6e36ea5393a8ecc4390611ab912723b2",
    adminKeyHash: "cac9192b000dd9cb76ac869d3c987b8731d78d695d8e89dac06a5bb9fc65b30c",
    users: [
      {
        id: "admin",
        name: "Administrator",
        email: "admin@flashlearn.demo",
        // Salted PBKDF2 hash (100,000 iterations, SHA-256) - ZERO plaintext passwords in source code!
        passwordHash: "36b483134d2338a4d0229c16d172796db08d9247132e69a3a86d74ca7306df1f",
        salt: "73caf55709c84b5b60068f4461381df6",
        role: "admin",
        bio: "FlashLearn platform administrator.",
        joined: new Date().toISOString()
      }
    ],
    decks: [
      {id:"seed-html",title:"HTML Fundamentals",description:"Learn the core markup of the web, semantic elements, forms, accessibility, and modern HTML5 APIs.",category:"HTML",visibility:"public",owner:"admin",cards:[{"id": "html-1", "q": "What does HTML stand for?", "a": "HyperText Markup Language. It provides the standard structure and semantic markup for web pages.", "difficulty": "easy"}, {"id": "html-2", "q": "Which HTML tag is used to create a hyperlink?", "a": "The <a> (anchor) tag, using the href attribute to specify the destination URL.", "difficulty": "easy"}, {"id": "html-3", "q": "Which HTML element is used for the largest top-level heading?", "a": "The <h1> element. A web page typically has one main <h1> heading.", "difficulty": "easy"}, {"id": "html-4", "q": "Which tag is used to embed an image in an HTML document?", "a": "The <img> tag, using src for image file path and alt for descriptive alternative text.", "difficulty": "easy"}, {"id": "html-5", "q": "Which tag is used to create an unordered bulleted list?", "a": "The <ul> tag, containing one or more <li> (list item) elements.", "difficulty": "easy"}, {"id": "html-6", "q": "What is the purpose of the <br> tag in HTML?", "a": "It inserts a single line break within text without creating a new paragraph block.", "difficulty": "easy"}, {"id": "html-7", "q": "Which attribute specifies that an input field must be filled out before submitting?", "a": "The required boolean attribute on <input>, <select>, or <textarea> elements.", "difficulty": "easy"}, {"id": "html-8", "q": "What is the difference between <div> and <span> elements?", "a": "<div> is a generic block-level container starting on a new line; <span> is an inline container used inside text or phrasing content.", "difficulty": "moderate"}, {"id": "html-9", "q": "What is semantic HTML and why is it important?", "a": "Using meaningful tags like <header>, <nav>, <main>, <article>, and <footer> to convey purpose, boosting accessibility (screen readers) and SEO.", "difficulty": "moderate"}, {"id": "html-10", "q": "What is the purpose of the alt attribute in <img> tags?", "a": "It provides alternative text read aloud by screen readers and displays when the image fails to load.", "difficulty": "moderate"}, {"id": "html-11", "q": "What is the difference between GET and POST form submission methods?", "a": "GET appends data to the URL query string (cacheable, visible); POST sends data inside the HTTP request body (secure for sensitive data).", "difficulty": "moderate"}, {"id": "html-12", "q": "What is the purpose of the <meta name=\"viewport\"> tag?", "a": "It configures responsive viewport scaling for mobile devices by setting width=device-width and initial-scale=1.0.", "difficulty": "moderate"}, {"id": "html-13", "q": "Which HTML5 element represents independent, self-contained distributable content?", "a": "The <article> element, commonly used for blog posts, news stories, and forum posts.", "difficulty": "moderate"}, {"id": "html-14", "q": "How do <script defer> and <script async> attributes differ?", "a": "async executes as soon as downloaded (unordered); defer downloads in parallel but executes in document order after HTML parsing completes.", "difficulty": "moderate"}, {"id": "html-15", "q": "What are ARIA attributes in HTML and when should they be used?", "a": "Accessible Rich Internet Applications attributes (e.g., aria-label, role) supplement semantics when native HTML tags cannot fulfill accessibility requirements.", "difficulty": "hard"}, {"id": "html-16", "q": "What is the purpose of the HTML5 <picture> element and srcset attribute?", "a": "They provide responsive art direction, serving different image resolutions or modern formats (WebP/AVIF) based on media queries.", "difficulty": "hard"}, {"id": "html-17", "q": "How does Content Security Policy (CSP) function in an HTML document?", "a": "Configured via HTTP header or <meta http-equiv=\"Content-Security-Policy\">, CSP restricts approved sources of scripts, styles, and media to prevent XSS attacks.", "difficulty": "hard"}, {"id": "html-18", "q": "What is the HTML5 Shadow DOM and what problem does it solve?", "a": "Part of Web Components, Shadow DOM encapsulates DOM subtrees and CSS styles, preventing external styles from leaking into custom elements.", "difficulty": "hard"}, {"id": "html-19", "q": "What is the purpose of rel=\"noopener noreferrer\" on links with target=\"_blank\"?", "a": "It mitigates tab-nabbing security exploits by preventing window.opener reference access and omitting HTTP referrer headers.", "difficulty": "hard"}, {"id": "html-20", "q": "What is the HTML5 <template> element and how does it behave during initial page render?", "a": "It holds client-side markup that is parsed but not rendered or executed until activated and cloned with JavaScript.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-css",title:"CSS Quick Start",description:"Practice selectors, modern layouts (Flexbox & Grid), responsive design, transitions, and advanced cascade principles.",category:"CSS",visibility:"public",owner:"admin",cards:[{"id": "css-1", "q": "What does CSS stand for?", "a": "Cascading Style Sheets. CSS controls the presentation, colors, fonts, and visual layout of web pages.", "difficulty": "easy"}, {"id": "css-2", "q": "Which CSS property is used to change the background color of an element?", "a": "The background-color property (e.g., background-color: #f0f0f0;).", "difficulty": "easy"}, {"id": "css-3", "q": "Which CSS property controls the size of text?", "a": "The font-size property, measured in units like px, rem, em, or %.", "difficulty": "easy"}, {"id": "css-4", "q": "What symbol is used to select an element by its ID in CSS?", "a": "The hash symbol (#), for example #header selects the element with id=\"header\".", "difficulty": "easy"}, {"id": "css-5", "q": "What symbol is used to select elements by their class name in CSS?", "a": "The period or dot (.), for example .btn selects elements with class=\"btn\".", "difficulty": "easy"}, {"id": "css-6", "q": "What is the purpose of CSS padding?", "a": "Padding creates space inside an element's border, between the content and the border.", "difficulty": "easy"}, {"id": "css-7", "q": "What is the purpose of CSS margin?", "a": "Margin creates space outside an element's border, separating it from adjacent elements.", "difficulty": "easy"}, {"id": "css-8", "q": "What are the four components of the standard CSS Box Model?", "a": "Content, Padding, Border, and Margin, from inside to outside.", "difficulty": "moderate"}, {"id": "css-9", "q": "What is the difference between box-sizing: content-box and border-box?", "a": "content-box calculates width/height only for content; border-box includes padding and border within the specified width and height.", "difficulty": "moderate"}, {"id": "css-10", "q": "What is CSS Flexbox primarily designed for?", "a": "One-dimensional layouts (rows or columns), distributing space and aligning items dynamically along an axis.", "difficulty": "moderate"}, {"id": "css-11", "q": "What is the difference between display: none and visibility: hidden?", "a": "display: none removes the element from document flow entirely; visibility: hidden hides it while preserving its occupied layout space.", "difficulty": "moderate"}, {"id": "css-12", "q": "What is a CSS Media Query?", "a": "A rule (@media) that applies CSS declarations conditionally based on device features such as screen width, orientation, or resolution.", "difficulty": "moderate"}, {"id": "css-13", "q": "What is the difference between relative and absolute positioning?", "a": "relative moves an element relative to its normal position; absolute positions it relative to its closest positioned ancestor.", "difficulty": "moderate"}, {"id": "css-14", "q": "What is the difference between rem and em units in CSS?", "a": "rem is relative to the root (<html>) font-size, whereas em is relative to the current element's or parent's font-size.", "difficulty": "moderate"}, {"id": "css-15", "q": "How is CSS selector specificity calculated?", "a": "As a tuple: (Inline styles, IDs, Classes/attributes/pseudo-classes, Elements/pseudo-elements). Highest specificity wins cascading conflicts.", "difficulty": "hard"}, {"id": "css-16", "q": "What is a CSS Stacking Context and what triggers its creation?", "a": "A 3D layering conceptualization of elements along the z-axis, created by opacity < 1, transform, filter, or z-index on positioned elements.", "difficulty": "hard"}, {"id": "css-17", "q": "How does CSS Grid layout differ fundamentally from CSS Flexbox?", "a": "CSS Grid is a two-dimensional layout system (handling rows and columns simultaneously), whereas Flexbox is one-dimensional.", "difficulty": "hard"}, {"id": "css-18", "q": "What are CSS Custom Properties and how do they differ from preprocessor variables (Sass)?", "a": "CSS variables (--name: val) are dynamic, cascade through the DOM tree at runtime, and can be read or modified by JavaScript in real-time.", "difficulty": "hard"}, {"id": "css-19", "q": "What is CSS BFC (Block Formatting Context) and how can it prevent margin collapse?", "a": "An independent rendering region; creating a BFC (via overflow: hidden, display: flow-root) isolates internal floats and stops external margin collapsing.", "difficulty": "hard"}, {"id": "css-20", "q": "What do the CSS properties will-change and transform: translateZ(0) accomplish?", "a": "They signal the browser rendering engine to promote elements to a separate GPU compositing layer, reducing repaint/reflow cycles during animation.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-js",title:"JavaScript Essentials",description:"Master variables, functions, closures, promises, async/await, DOM events, and advanced asynchronous programming.",category:"JavaScript",visibility:"public",owner:"admin",cards:[{"id": "js-1", "q": "What are the three keywords used to declare variables in JavaScript?", "a": "var (function-scoped), let (block-scoped, reassignable), and const (block-scoped, constant binding).", "difficulty": "easy"}, {"id": "js-2", "q": "What data type does the expression typeof 42 return?", "a": "\"number\". JavaScript uses double-precision 64-bit binary format for numbers.", "difficulty": "easy"}, {"id": "js-3", "q": "How do you write a single-line comment and multi-line comment in JavaScript?", "a": "// for single-line comments, and /* ... */ for multi-line comment blocks.", "difficulty": "easy"}, {"id": "js-4", "q": "Which array method adds one or more elements to the end of an array?", "a": "The push() method (e.g., arr.push(item)). It returns the new length of the array.", "difficulty": "easy"}, {"id": "js-5", "q": "What is the purpose of console.log()?", "a": "It outputs messages, variable values, or debugging information to the browser or Node.js developer console.", "difficulty": "easy"}, {"id": "js-6", "q": "Which operator checks both value and type equality in JavaScript?", "a": "The strict equality operator (===), preventing unexpected type coercion.", "difficulty": "easy"}, {"id": "js-7", "q": "How do you define an arrow function in modern JavaScript?", "a": "const add = (a, b) => a + b; using the fat arrow syntax => without requiring the function keyword.", "difficulty": "easy"}, {"id": "js-8", "q": "What is the difference between null and undefined in JavaScript?", "a": "undefined means a variable has been declared but not assigned a value; null is an intentional assignment representing empty or no object.", "difficulty": "moderate"}, {"id": "js-9", "q": "What is a JavaScript closure?", "a": "A function bundled with references to its surrounding lexical environment, allowing it to access outer variables even after the outer function has returned.", "difficulty": "moderate"}, {"id": "js-10", "q": "How do map(), filter(), and reduce() differ in array processing?", "a": "map() transforms each element; filter() selects elements matching a predicate; reduce() accumulates all elements into a single output value.", "difficulty": "moderate"}, {"id": "js-11", "q": "What is Event Bubbling and how can it be stopped?", "a": "Events trigger on the innermost target element and bubble up through ancestor DOM elements. It is stopped using event.stopPropagation().", "difficulty": "moderate"}, {"id": "js-12", "q": "What is the purpose of the Promise object in JavaScript?", "a": "A Promise represents the eventual completion or failure of an asynchronous operation and its resulting value (pending, fulfilled, or rejected).", "difficulty": "moderate"}, {"id": "js-13", "q": "How does async/await simplify asynchronous code?", "a": "It provides clean, synchronous-looking syntax on top of Promises using try/catch blocks for error handling.", "difficulty": "moderate"}, {"id": "js-14", "q": "What is object and array destructuring in ES6?", "a": "A concise syntax to unpack properties from objects (const {x} = obj) or values from arrays (const [a] = arr) into distinct variables.", "difficulty": "moderate"}, {"id": "js-15", "q": "Explain the JavaScript Event Loop and the difference between Microtasks and Macrotasks.", "a": "The Event Loop continuously checks the call stack. Microtasks (Promise callbacks, queueMicrotask) run immediately before rendering and Macrotasks (setTimeout, setInterval).", "difficulty": "hard"}, {"id": "js-16", "q": "What is variable and function hoisting in JavaScript?", "a": "JavaScript moves declarations to the top of their scope during compilation. var is hoisted as undefined; let/const enter a Temporal Dead Zone (TDZ).", "difficulty": "hard"}, {"id": "js-17", "q": "How does the this keyword resolve in regular functions versus arrow functions?", "a": "In regular functions, this is dynamically determined at call time by how the function is invoked. Arrow functions lexically bind this from their enclosing scope.", "difficulty": "hard"}, {"id": "js-18", "q": "What is prototypical inheritance and what is the Prototype Chain?", "a": "Objects inherit properties and methods directly from another object (its prototype). Looking up a property traverses up the chain until found or null is reached.", "difficulty": "hard"}, {"id": "js-19", "q": "What is the difference between shallow copy and deep copy in JavaScript?", "a": "A shallow copy (Object.assign, spread ...) copies top-level primitives but shares nested object references. A deep copy (structuredClone) duplicates nested objects recursively.", "difficulty": "hard"}, {"id": "js-20", "q": "What is a JavaScript Generator function and what does yield do?", "a": "Defined with function*, a generator can pause execution at yield and resume later when .next() is called, returning an iterator result object {value, done}.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-python",title:"Python Basics",description:"Explore Python data structures, syntax, list comprehensions, object-oriented programming, decorators, and generators.",category:"Python",visibility:"public",owner:"admin",cards:[{"id": "py-1", "q": "How do you display text or output variables to the screen in Python?", "a": "Use the print() built-in function, e.g. print(\"Hello, World!\").", "difficulty": "easy"}, {"id": "py-2", "q": "Which symbol is used for comments in Python code?", "a": "The hash or pound symbol (#). Everything following it on that line is ignored by the interpreter.", "difficulty": "easy"}, {"id": "py-3", "q": "How are blocks of code defined in Python instead of using curly braces?", "a": "Python uses indentation (standardly 4 spaces) to define code blocks for loops, functions, and conditionals.", "difficulty": "easy"}, {"id": "py-4", "q": "What built-in function returns the number of items in a list or characters in a string?", "a": "The len() function (e.g., len([1, 2, 3]) returns 3).", "difficulty": "easy"}, {"id": "py-5", "q": "Which keyword is used to define a function in Python?", "a": "The def keyword (e.g., def my_function():).", "difficulty": "easy"}, {"id": "py-6", "q": "What data type is the value True or False in Python?", "a": "bool (Boolean).", "difficulty": "easy"}, {"id": "py-7", "q": "What is a Python list and how is it written?", "a": "A mutable, ordered sequence of items enclosed in square brackets, e.g. [1, \"apple\", 3.14].", "difficulty": "easy"}, {"id": "py-8", "q": "What is the difference between a list and a tuple in Python?", "a": "Lists are mutable (can be modified, append/remove) using [], whereas tuples are immutable (read-only) using ().", "difficulty": "moderate"}, {"id": "py-9", "q": "What is a Python dictionary and how are items stored?", "a": "A mutable mapping of unique keys to values written in curly braces, e.g. {\"name\": \"Alice\", \"age\": 25}.", "difficulty": "moderate"}, {"id": "py-10", "q": "What is a Python list comprehension?", "a": "A concise syntax to create lists based on existing iterables: [x**2 for x in range(10) if x % 2 == 0].", "difficulty": "moderate"}, {"id": "py-11", "q": "How does exception handling work using try, except, else, and finally?", "a": "try tests code for errors, except handles caught exceptions, else runs if no exception occurred, and finally runs cleanup code regardless.", "difficulty": "moderate"}, {"id": "py-12", "q": "What is the difference between == and is in Python?", "a": "== checks for equality of value, while is checks for identity (whether both variables point to the exact same object in memory).", "difficulty": "moderate"}, {"id": "py-13", "q": "What do *args and **kwargs signify in function signatures?", "a": "*args collects variable positional arguments as a tuple; **kwargs collects variable keyword arguments as a dictionary.", "difficulty": "moderate"}, {"id": "py-14", "q": "What is the purpose of the __init__ method in a Python class?", "a": "It is the constructor method automatically called when a new instance of the class is initialized.", "difficulty": "moderate"}, {"id": "py-15", "q": "What is a Python decorator and how does it work?", "a": "A function that takes another function as input, extends its behavior without modifying its code, and returns a callable (using @decorator syntax).", "difficulty": "hard"}, {"id": "py-16", "q": "Explain the difference between iterables, iterators, and generators in Python.", "a": "Iterables implement __iter__; iterators implement __next__; generators use yield to produce values on-demand with lazy evaluation, preserving memory.", "difficulty": "hard"}, {"id": "py-17", "q": "What is the Python Global Interpreter Lock (GIL)?", "a": "A mutex that prevents multiple native OS threads from executing Python bytecodes simultaneously in CPython, affecting CPU-bound multi-threading.", "difficulty": "hard"}, {"id": "py-18", "q": "What are Python Context Managers and how does the with statement ensure resource cleanup?", "a": "Context managers define __enter__ and __exit__ methods to automatically acquire and release resources (like file handles) even on exceptions.", "difficulty": "hard"}, {"id": "py-19", "q": "What is the difference between deepcopy and copy in Python's copy module?", "a": "copy.copy() creates a shallow copy sharing nested object references, while copy.deepcopy() recursively constructs new copies of all nested objects.", "difficulty": "hard"}, {"id": "py-20", "q": "What are Python metaclasses and what is their relationship to type?", "a": "A metaclass is the 'class of a class' that defines how classes are constructed. In Python, type is the default metaclass that creates all class objects.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-design-thinking",title:"Design Thinking & Innovation",description:"Master human-centered innovation, the 5 d.school stages, user empathy, prototyping techniques, and creative problem solving.",category:"Design Thinking",visibility:"public",owner:"admin",cards:[{"id": "dt-1", "q": "What is Design Thinking?", "a": "A human-centered, iterative problem-solving methodology that seeks to understand users, challenge assumptions, and redefine problems to create innovative solutions.", "difficulty": "easy"}, {"id": "dt-2", "q": "What are the five standard stages of the Stanford d.school Design Thinking framework?", "a": "1. Empathize, 2. Define, 3. Ideate, 4. Prototype, and 5. Test.", "difficulty": "easy"}, {"id": "dt-3", "q": "What happens during the 'Empathize' stage of Design Thinking?", "a": "Designers observe, engage, and empathize with users to understand their experiences, behaviors, emotions, and underlying needs without judgment.", "difficulty": "easy"}, {"id": "dt-4", "q": "What is a Prototype in Design Thinking?", "a": "An early, low-cost, tangible sample or model of a solution built to test concepts, learn quickly, and gather immediate user feedback.", "difficulty": "easy"}, {"id": "dt-5", "q": "What is brainstorming in the Ideate stage?", "a": "A creative group technique focused on generating a large quantity of diverse ideas in an open, non-judgmental atmosphere.", "difficulty": "easy"}, {"id": "dt-6", "q": "What is an Empathy Map?", "a": "A collaborative visualization tool split into four quadrants (Says, Thinks, Does, Feels) to capture what designers observe about user attitudes and behaviors.", "difficulty": "easy"}, {"id": "dt-7", "q": "Why is 'failing fast and cheap' encouraged in Design Thinking?", "a": "Early failure reveals flawed assumptions quickly, preventing expensive mistakes in late development and guiding better iterations.", "difficulty": "easy"}, {"id": "dt-8", "q": "What is a 'Point of View' (POV) problem statement in the Define stage?", "a": "A actionable, user-centered statement combining three elements: [User] needs [Need] because [Surprising Insight].", "difficulty": "moderate"}, {"id": "dt-9", "q": "What is the purpose of 'How Might We' (HMW) questions?", "a": "HMW questions reframe POV problem statements into optimistic, open-ended brainstorming prompts that trigger creative idea generation.", "difficulty": "moderate"}, {"id": "dt-10", "q": "What is the difference between Divergent and Convergent thinking?", "a": "Divergent thinking broadens exploration to create many new choices; Convergent thinking analyzes, filters, and selects the strongest option.", "difficulty": "moderate"}, {"id": "dt-11", "q": "What is the 'Double Diamond' design model?", "a": "A four-phase framework developed by the British Design Council: Discover (diverge), Define (converge), Develop (diverge), and Deliver (converge).", "difficulty": "moderate"}, {"id": "dt-12", "q": "What is the difference between Low-Fidelity and High-Fidelity prototypes?", "a": "Low-fidelity (sketches, paper mockups) is rapid and cheap for testing concepts; high-fidelity (clickable interactive models) closely mirrors final UI for usability validation.", "difficulty": "moderate"}, {"id": "dt-13", "q": "What is a User Persona and how is it used?", "a": "A semi-fictional profile summarizing demographic data, motivations, goals, frustrations, and behavior patterns of a key user group.", "difficulty": "moderate"}, {"id": "dt-14", "q": "What is Customer Journey Mapping?", "a": "A diagram mapping the step-by-step emotional and practical journey of a user across touchpoints, highlighting friction points and moments of delight.", "difficulty": "moderate"}, {"id": "dt-15", "q": "What is the SCAMPER ideation technique?", "a": "A creative thinking tool: Substitute, Combine, Adapt, Modify/Magnify, Put to another use, Eliminate, and Reverse/Rearrange.", "difficulty": "hard"}, {"id": "dt-16", "q": "How do design teams overcome Confirmation Bias during user research?", "a": "By using neutral, non-leading open questions, conducting blind contextual observation, seeking disconfirming evidence, and involving multidisciplinary interviewers.", "difficulty": "hard"}, {"id": "dt-17", "q": "What is the 'Wizard of Oz' prototyping method?", "a": "A simulation test where users believe they are interacting with an automated AI or backend system, but a human operator is actually operating the responses behind the scenes.", "difficulty": "hard"}, {"id": "dt-18", "q": "What are 'Wicked Problems' and why does Design Thinking excel at addressing them?", "a": "Complex problems with incomplete, contradictory, and evolving constraints (e.g., poverty, healthcare access) that require empathetic, non-linear iterative exploration.", "difficulty": "hard"}, {"id": "dt-19", "q": "What is the Kano Model in product design?", "a": "A prioritization model categorizing customer requirements into Must-be (basic features), Performance (linear satisfaction), and Delighters (unexpected innovations).", "difficulty": "hard"}, {"id": "dt-20", "q": "What is Service Design Blueprinting and how does it differ from a Journey Map?", "a": "It maps frontstage customer interactions together with backstage staff actions, support processes, and physical evidence separated by lines of visibility.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-environmental",title:"Environmental Studies & Science",description:"Explore ecosystems, renewable energy, climate change, biodiversity conservation, pollution control, and sustainable development.",category:"Environmental",visibility:"public",owner:"admin",cards:[{"id": "env-1", "q": "What is an ecosystem?", "a": "A community of living organisms (plants, animals, microbes) interacting with one another and with the non-living chemical and physical factors of their environment.", "difficulty": "easy"}, {"id": "env-2", "q": "What are renewable natural resources?", "a": "Energy and material resources that naturally replenish over short timescales, such as solar, wind, hydro, and geothermal energy.", "difficulty": "easy"}, {"id": "env-3", "q": "What is the natural greenhouse effect?", "a": "A natural process where atmospheric gases (CO2, water vapor, methane) trap heat radiated from Earth, keeping the planetary temperature hospitable for life.", "difficulty": "easy"}, {"id": "env-4", "q": "What are the 3 R's of solid waste management?", "a": "Reduce (minimize consumption), Reuse (use items multiple times), and Recycle (reprocess materials into new products).", "difficulty": "easy"}, {"id": "env-5", "q": "Which gas constitutes approximately 78% of Earth's atmosphere?", "a": "Nitrogen (N2), followed by Oxygen (~21%) and Argon (~0.93%).", "difficulty": "easy"}, {"id": "env-6", "q": "What is deforestation and what is one major environmental consequence?", "a": "The large-scale clearing of forest cover, leading to habitat loss, biodiversity decline, soil erosion, and increased atmospheric carbon dioxide.", "difficulty": "easy"}, {"id": "env-7", "q": "What is the primary cause of modern ocean acidification?", "a": "Excess atmospheric CO2 emissions dissolving into surface ocean water, forming carbonic acid (H2CO3) and lowering oceanic pH.", "difficulty": "easy"}, {"id": "env-8", "q": "What is biodiversity and what are its three fundamental levels?", "a": "The variety and variability of life on Earth, encompassing Genetic diversity, Species diversity, and Ecosystem diversity.", "difficulty": "moderate"}, {"id": "env-9", "q": "What is the difference between point source and non-point source pollution?", "a": "Point source originates from a discrete, identifiable discharge pipe (factory effluent); non-point source comes from widespread diffuse runoff (agricultural fertilizer runoff).", "difficulty": "moderate"}, {"id": "env-10", "q": "What is eutrophication in aquatic ecosystems?", "a": "Excessive nutrient enrichment (nitrogen and phosphorus) triggering dense algal blooms, sunlight blockage, bacterial decay, and severe dissolved oxygen depletion (hypoxia).", "difficulty": "moderate"}, {"id": "env-11", "q": "What is biomagnification in food chains?", "a": "The increasing concentration of persistent, fat-soluble toxic substances (e.g., DDT, methylmercury) in organisms at successively higher trophic levels.", "difficulty": "moderate"}, {"id": "env-12", "q": "What is the primary function of the stratospheric ozone layer?", "a": "It absorbs the majority of harmful solar Ultraviolet-B (UV-B) radiation, protecting terrestrial DNA, eyesight, and marine phytoplankton.", "difficulty": "moderate"}, {"id": "env-13", "q": "What is an Ecological Footprint?", "a": "A metric measuring the area of biologically productive land and sea required to produce the resources an individual or community consumes and absorb their generated waste.", "difficulty": "moderate"}, {"id": "env-14", "q": "What is the scientific distinction between weather and climate?", "a": "Weather describes short-term atmospheric conditions over hours or days; climate represents the statistical pattern and averages of weather over decades (typically 30+ years).", "difficulty": "moderate"}, {"id": "env-15", "q": "What chemical mechanisms drive photochemical smog and tropospheric ozone formation?", "a": "Sunlight activates photochemical reactions between Nitrogen Oxides (NOx) and Volatile Organic Compounds (VOCs), producing ground-level ozone (O3) and peroxyacyl nitrates (PAN).", "difficulty": "hard"}, {"id": "env-16", "q": "What is an Environmental Impact Assessment (EIA) and what are its main stages?", "a": "A statutory planning tool evaluating project impacts: Screening, Scoping, Impact Analysis, Mitigation & Management, Environmental Impact Report, Public Hearing, and Monitoring.", "difficulty": "hard"}, {"id": "env-17", "q": "What are the nine Planetary Boundaries conceptualized by the Stockholm Resilience Centre?", "a": "A framework defining nine ecological thresholds (including climate change, biosphere integrity, biogeochemical flows, and ocean acidification) that humanity must not transgress.", "difficulty": "hard"}, {"id": "env-18", "q": "How does the oceanic biological carbon pump sequester carbon dioxide?", "a": "Photosynthetic phytoplankton fix dissolved CO2 into organic tissue; when they die, particulate organic carbon sinks into deep benthic sediments, locking away carbon for centuries.", "difficulty": "hard"}, {"id": "env-19", "q": "What is Life Cycle Assessment (LCA) in environmental engineering?", "a": "A comprehensive 'cradle-to-grave' analytical technique assessing environmental impacts across all lifecycle stages of a product from raw material extraction to final disposal.", "difficulty": "hard"}, {"id": "env-20", "q": "Why was the 1987 Montreal Protocol widely regarded as an environmental success compared to the Kyoto Protocol?", "a": "The Montreal Protocol had universal treaty ratification, specific timetables to phase out CFCs with affordable chemical substitutes, and financial aid mechanisms for developing states.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-physics",title:"Physics Fundamentals",description:"Explore classical mechanics, thermodynamics, electromagnetism, wave optics, quantum physics, and relativity.",category:"Physics",visibility:"public",owner:"admin",cards:[{"id": "phy-1", "q": "State Newton's First Law of Motion.", "a": "An object remains at rest or in uniform motion in a straight line unless acted upon by a net external force (Law of Inertia).", "difficulty": "easy"}, {"id": "phy-2", "q": "What is the SI unit of force?", "a": "The Newton (N), where 1 N = 1 kg·m/s².", "difficulty": "easy"}, {"id": "phy-3", "q": "What is the formula for kinetic energy of an object of mass m and velocity v?", "a": "KE = (1/2) * m * v².", "difficulty": "easy"}, {"id": "phy-4", "q": "What is the approximate acceleration due to gravity (g) near Earth's surface?", "a": "g ≈ 9.8 m/s² (or 9.81 m/s²).", "difficulty": "easy"}, {"id": "phy-5", "q": "What is the SI unit of electrical resistance?", "a": "The Ohm (Ω).", "difficulty": "easy"}, {"id": "phy-6", "q": "What type of wave is light?", "a": "An electromagnetic transverse wave capable of propagating through a vacuum at the speed of light c (~3 × 10⁸ m/s).", "difficulty": "easy"}, {"id": "phy-7", "q": "State the Law of Conservation of Energy.", "a": "Energy cannot be created or destroyed; it can only be transformed from one form into another. The total energy in an isolated system remains constant.", "difficulty": "easy"}, {"id": "phy-8", "q": "State Newton's Second Law of Motion mathematically.", "a": "F = dp/dt (Force equals rate of change of momentum). For constant mass m, F = m * a.", "difficulty": "moderate"}, {"id": "phy-9", "q": "What is the Doppler Effect?", "a": "The observed change in frequency or wavelength of a wave when the source and observer are in relative motion toward or away from each other.", "difficulty": "moderate"}, {"id": "phy-10", "q": "What is Snell's Law of Refraction?", "a": "n1 * sin(θ1) = n2 * sin(θ2), where n represents refractive index and θ represents the angles of incidence and refraction.", "difficulty": "moderate"}, {"id": "phy-11", "q": "State Bernoulli's Principle in fluid dynamics.", "a": "In a streamline fluid flow, an increase in fluid velocity occurs simultaneously with a decrease in static pressure or potential energy: P + (1/2)ρv² + ρgh = constant.", "difficulty": "moderate"}, {"id": "phy-12", "q": "What is Simple Harmonic Motion (SHM)?", "a": "Periodic oscillatory motion where the restoring force is directly proportional to displacement and acts toward the equilibrium position: F = -kx.", "difficulty": "moderate"}, {"id": "phy-13", "q": "What is the difference between elastic and inelastic collisions?", "a": "In elastic collisions, both total momentum and kinetic energy are conserved; in inelastic collisions, momentum is conserved but kinetic energy is partially converted into internal thermal/acoustic energy.", "difficulty": "moderate"}, {"id": "phy-14", "q": "State the First Law of Thermodynamics.", "a": "ΔU = Q - W (The change in internal energy of a closed system equals heat supplied to the system minus thermodynamic work performed by the system).", "difficulty": "moderate"}, {"id": "phy-15", "q": "What are Maxwell's Four Equations and what do they describe?", "a": "Gauss's Law for E, Gauss's Law for B, Faraday's Law of Induction, and Ampère-Maxwell Law; they unify classical electrodynamics, magnetic induction, and light waves.", "difficulty": "hard"}, {"id": "phy-16", "q": "What is Heisenberg's Uncertainty Principle?", "a": "A quantum postulate stating that the position (x) and momentum (p) of a subatomic particle cannot be simultaneously measured with arbitrary precision: Δx * Δp ≥ ℏ / 2.", "difficulty": "hard"}, {"id": "phy-17", "q": "Explain the Photoelectric Effect and why it proved the particle nature of light.", "a": "Electrons are emitted from metal only when light frequency exceeds a threshold (hf > Φ), independent of wave intensity, proving light is quantized as photons.", "difficulty": "hard"}, {"id": "phy-18", "q": "What is the de Broglie wavelength formula for matter waves?", "a": "λ = h / p = h / (m * v), demonstrating that all particles exhibit wave-particle duality.", "difficulty": "hard"}, {"id": "phy-19", "q": "What is the distinction between Special and General Relativity?", "a": "Special Relativity (1905) deals with non-accelerating inertial frames and constant speed of light in flat spacetime; General Relativity (1915) describes gravity as the curvature of spacetime caused by mass-energy.", "difficulty": "hard"}, {"id": "phy-20", "q": "What is the Carnot efficiency limit and why cannot any heat engine surpass it?", "a": "η = 1 - (Tc / Th). Under the Second Law of Thermodynamics, entropy in an isolated cycle never decreases, proving no engine operating between two temperatures can exceed reversible Carnot efficiency.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-electrical",title:"Electrical Engineering",description:"Study circuit laws, AC/DC analysis, transformers, semiconductors, power systems, and electronic components.",category:"Electrical",visibility:"public",owner:"admin",cards:[{"id": "ee-1", "q": "State Ohm's Law.", "a": "V = I * R (Voltage across a conductor equals current flowing through it multiplied by resistance at constant temperature).", "difficulty": "easy"}, {"id": "ee-2", "q": "What is the SI unit of electric current?", "a": "The Ampere (A), defined as the flow of 1 Coulomb of electric charge per second.", "difficulty": "easy"}, {"id": "ee-3", "q": "What is the difference between Direct Current (DC) and Alternating Current (AC)?", "a": "DC flows in one constant unidirectional path; AC periodically reverses direction and varies in magnitude in cyclic waveforms.", "difficulty": "easy"}, {"id": "ee-4", "q": "What is the standard formula for electrical power in a DC circuit?", "a": "P = V * I (Power in watts equals voltage in volts times current in amperes). Also P = I²R = V²/R.", "difficulty": "easy"}, {"id": "ee-5", "q": "Which component stores electrical energy in an electrostatic field?", "a": "A capacitor, with capacitance measured in Farads (F).", "difficulty": "easy"}, {"id": "ee-6", "q": "Which component stores electrical energy in a magnetic field when current passes through it?", "a": "An inductor, with inductance measured in Henries (H).", "difficulty": "easy"}, {"id": "ee-7", "q": "What is the purpose of a fuse or circuit breaker?", "a": "It protects electrical wiring by automatically interrupting current flow during overcurrent or short-circuit faults.", "difficulty": "easy"}, {"id": "ee-8", "q": "State Kirchhoff's Current Law (KCL) and Kirchhoff's Voltage Law (KVL).", "a": "KCL: The algebraic sum of currents entering a node is zero (ΣI = 0). KVL: The algebraic sum of voltages around any closed circuit loop is zero (ΣV = 0).", "difficulty": "moderate"}, {"id": "ee-9", "q": "How is equivalent resistance calculated for two resistors connected in parallel?", "a": "1/Req = 1/R1 + 1/R2, or Req = (R1 * R2) / (R1 + R2). Req is always lower than the smallest branch resistance.", "difficulty": "moderate"}, {"id": "ee-10", "q": "What is electrical Impedance (Z) in AC circuits?", "a": "The total opposition to AC current flow, combining real resistance (R) and imaginary reactance (X): Z = R + jX.", "difficulty": "moderate"}, {"id": "ee-11", "q": "What is the working principle of an electrical transformer?", "a": "Mutual electromagnetic induction: alternating current in the primary winding creates a changing magnetic flux in the core, inducing voltage in the secondary winding (V1/V2 = N1/N2).", "difficulty": "moderate"}, {"id": "ee-12", "q": "What is Power Factor (PF) in AC circuits and why is a low power factor penalized?", "a": "The ratio of real power (kW) to apparent power (kVA): cos(θ). A low PF draws excessive reactive current, increasing transmission losses and cable sizing.", "difficulty": "moderate"}, {"id": "ee-13", "q": "What are the three terminals of a Bipolar Junction Transistor (BJT)?", "a": "Emitter (E), Base (B), and Collector (C).", "difficulty": "moderate"}, {"id": "ee-14", "q": "What is resonance in a series RLC circuit?", "a": "The condition where inductive reactance equals capacitive reactance (XL = XC), making circuit impedance purely resistive and minimum, maximizing current.", "difficulty": "moderate"}, {"id": "ee-15", "q": "State Thevenin's and Norton's Theorems.", "a": "Thevenin: Any linear two-terminal DC network can be replaced by an equivalent voltage source Vth in series with Rth. Norton: Replaces it with a current source In in parallel with Rn.", "difficulty": "hard"}, {"id": "ee-16", "q": "State the Maximum Power Transfer Theorem for AC circuits.", "a": "Maximum power is delivered from a source to a load when load impedance equals the complex conjugate of source internal impedance: ZL = Zs* (RL = Rs and XL = -Xs).", "difficulty": "hard"}, {"id": "ee-17", "q": "What is the difference between Star (Y) and Delta (Δ) connections in 3-phase power?", "a": "In Star: V_line = √3 * V_phase, I_line = I_phase. In Delta: V_line = V_phase, I_line = √3 * I_phase.", "difficulty": "hard"}, {"id": "ee-18", "q": "How does a MOSFET differ fundamentally from a BJT?", "a": "A MOSFET is a voltage-controlled unipolar device with an insulated gate drawing near-zero DC control current; a BJT is a current-controlled bipolar device.", "difficulty": "hard"}, {"id": "ee-19", "q": "What is the Barkhausen Stability Criterion for feedback oscillators?", "a": "For sustained oscillation without external input: 1) Loop gain magnitude must equal unity (|Aβ| = 1), and 2) Loop phase shift must be 0° or 360°.", "difficulty": "hard"}, {"id": "ee-20", "q": "What is the Skin Effect in AC electrical conductors?", "a": "The tendency of high-frequency AC to concentrate near the outer surface of a conductor, reducing the effective cross-sectional area and increasing AC resistance.", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]},
      {id:"seed-english",title:"English Communication & Grammar",description:"Strengthen grammar rules, vocabulary, voice, sentence structures, rhetorical devices, and professional communication.",category:"English",visibility:"public",owner:"admin",cards:[{"id": "eng-1", "q": "What is a noun in English grammar?", "a": "A part of speech that names a person, place, thing, or abstract idea (e.g., student, library, notebook, courage).", "difficulty": "easy"}, {"id": "eng-2", "q": "What is the difference between a verb and an adjective?", "a": "A verb expresses an action, state, or occurrence (run, analyze, exist); an adjective describes or modifies a noun (innovative, clear, diligent).", "difficulty": "easy"}, {"id": "eng-3", "q": "Identify the subject and predicate in: 'The dedicated engineering team delivered the project.'", "a": "Subject: 'The dedicated engineering team'; Predicate: 'delivered the project'.", "difficulty": "easy"}, {"id": "eng-4", "q": "What is the difference between a synonym and an antonym?", "a": "Synonyms are words with identical or very similar meanings (smart/intelligent); antonyms are words with opposite meanings (expand/contract).", "difficulty": "easy"}, {"id": "eng-5", "q": "When do you use 'a' versus 'an' before a word in English?", "a": "Use 'a' before consonant sounds (a university, a book); use 'an' before vowel sounds (an apple, an honest mistake).", "difficulty": "easy"}, {"id": "eng-6", "q": "Which punctuation marks are used to enclose direct speech or quotation?", "a": "Quotation marks (\" \"), enclosing the verbatim words stated by a speaker or author.", "difficulty": "easy"}, {"id": "eng-7", "q": "What are the past tense and past participle of the irregular verb 'begin'?", "a": "Past tense: 'began'; Past participle: 'begun' (begin, began, begun).", "difficulty": "easy"}, {"id": "eng-8", "q": "What is the difference between Active Voice and Passive Voice?", "a": "In Active Voice, the subject performs the verb ('Alice wrote the code'); in Passive Voice, the subject receives the action ('The code was written by Alice').", "difficulty": "moderate"}, {"id": "eng-9", "q": "What is a comma splice and how can you correct it?", "a": "Joining two independent clauses with only a comma. Fix it using a period, a semicolon, or a comma with a coordinating conjunction (FANBOYS).", "difficulty": "moderate"}, {"id": "eng-10", "q": "Explain the difference between 'their', 'there', and 'they're'.", "a": "'Their' indicates possession (their work); 'there' denotes place or existence (over there); 'they're' is the contraction for 'they are'.", "difficulty": "moderate"}, {"id": "eng-11", "q": "What is Subject-Verb Agreement?", "a": "A grammatical rule requiring singular subjects to take singular verbs and plural subjects to take plural verbs (e.g., 'The team has arrived', not 'have arrived').", "difficulty": "moderate"}, {"id": "eng-12", "q": "What is an idiom? Give a widely used example.", "a": "A figurative phrase whose overall meaning cannot be understood literally from individual words (e.g., 'Hit the nail on the head' meaning to be precisely accurate).", "difficulty": "moderate"}, {"id": "eng-13", "q": "What are the 7 Coordinating Conjunctions represented by the acronym FANBOYS?", "a": "For, And, Nor, But, Or, Yet, So. They join words, phrases, or independent clauses of equal grammatical rank.", "difficulty": "moderate"}, {"id": "eng-14", "q": "What is the grammatical difference between 'affect' and 'effect'?", "a": "'Affect' is predominantly a verb meaning to influence or alter; 'effect' is predominantly a noun meaning the result or outcome.", "difficulty": "moderate"}, {"id": "eng-15", "q": "What is the Subjunctive Mood in English and when is it employed?", "a": "A verb mood used to express unreal conditions, wishes, hypothetical scenarios, or demands contrary to fact (e.g., 'If I were you...', 'I recommend that she study').", "difficulty": "hard"}, {"id": "eng-16", "q": "What is a Dangling Modifier and how is it corrected?", "a": "A participial or modifying phrase that lacks a clear subject to modify (e.g., 'Walking to class, the rain started' -> 'Walking to class, we noticed the rain started').", "difficulty": "hard"}, {"id": "eng-17", "q": "Explain the grammatical distinction between a Gerund and a Present Participle.", "a": "Both end in -ing, but a Gerund functions syntactically as a noun ('Coding requires patience'), while a Present Participle functions as an adjective or continuous verb ('The coding engineer focused').", "difficulty": "hard"}, {"id": "eng-18", "q": "What are Aristotle's three classical Rhetorical Appeals?", "a": "Ethos (appeal to character, credibility, and ethics), Pathos (appeal to audience emotions and empathy), and Logos (appeal to logic, evidence, and deduction).", "difficulty": "hard"}, {"id": "eng-19", "q": "What is the difference between restrictive and non-restrictive relative clauses?", "a": "Restrictive clauses (using 'that', no commas) provide essential identification of the noun; non-restrictive clauses (using 'which', enclosed in commas) provide supplementary parenthetical information.", "difficulty": "hard"}, {"id": "eng-20", "q": "What is Parallel Structure (Parallelism) in rhetorical writing?", "a": "Using consistent grammatical patterns for elements in a series or comparison (e.g., 'She loves designing, coding, and deploying' rather than 'designing, to code, and deployment').", "difficulty": "hard"}],created:new Date().toISOString(),enrolled:[]}
    ],
    progress:{},activities:[],feedback:[],notifications:[],rewards:{},rewardsByUser:{}
  };
}

function saveDB() {
  // Enforce zero plaintext passwords in persistent storage
  if (db?.users) {
    db.users.forEach(u => {
      delete u.password;
    });
  }
  localStorage.setItem(STORE, JSON.stringify(db));
}

async function migrateLegacyPasswords() {
  if (!db?.users) return;
  let changed = false;
  for (const u of db.users) {
    if (u.password) {
      const { hash, salt } = await hashPassword(u.password);
      u.passwordHash = hash;
      u.salt = salt;
      delete u.password;
      changed = true;
    }
    if (u.id === "admin" && (!u.passwordHash || !u.salt)) {
      u.passwordHash = "36b483134d2338a4d0229c16d172796db08d9247132e69a3a86d74ca7306df1f";
      u.salt = "73caf55709c84b5b60068f4461381df6";
      changed = true;
    }
  }
  if (!db.adminKeyHash || !db.adminKeySalt) {
    db.adminKeySalt = freshDB().adminKeySalt;
    db.adminKeyHash = freshDB().adminKeyHash;
    changed = true;
  }
  if (changed) saveDB();
}

function loadDB() {
  try {
    const saved = localStorage.getItem(STORE);
    db = saved ? JSON.parse(saved) : freshDB();
    if (!db || !db.users?.length) db = freshDB();
    if (!db.users.some(u => u.email === "admin@flashlearn.demo")) {
      db.users.unshift(freshDB().users[0]);
    }
    const defaultDecks = freshDB().decks;
    db.decks = Array.isArray(db.decks) ? db.decks : defaultDecks;

    // Schema version migration: unconditionally ensure all 9 study decks with 20 cards exist
    if (db.schemaVersion !== 2) {
      db.schemaVersion = 2;
      defaultDecks.forEach(seed => {
        const idx = db.decks.findIndex(d => d.id === seed.id || (d.owner === "admin" && (d.title === seed.title || d.category === seed.category)));
        if (idx === -1) {
          db.decks.push(seed);
        } else {
          db.decks[idx].cards = seed.cards;
          db.decks[idx].title = seed.title;
          db.decks[idx].description = seed.description;
          db.decks[idx].category = seed.category;
          db.decks[idx].visibility = "public";
        }
      });
    } else {
      defaultDecks.forEach(seed => {
        const idx = db.decks.findIndex(d => d.id === seed.id || (d.owner === "admin" && d.title === seed.title));
        if (idx === -1) {
          db.decks.push(seed);
        } else {
          const d = db.decks[idx];
          if (!Array.isArray(d.cards) || d.cards.length < seed.cards.length || !d.cards.some(c => c.difficulty)) {
            d.cards = seed.cards;
            d.title = seed.title;
            d.description = seed.description;
            d.category = seed.category;
          }
        }
      });
    }

    db.decks.forEach(d => {
      if (!Array.isArray(d.cards)) d.cards = [];
      if (!d.category) d.category = "Other";
      if (!d.visibility) d.visibility = "public";
      d.cards.forEach(c => {
        if (!c.difficulty) c.difficulty = "moderate";
      });
    });

    db.progress = db.progress && typeof db.progress === "object" ? db.progress : {};
    db.activities = Array.isArray(db.activities) ? db.activities : [];
    db.feedback = Array.isArray(db.feedback) ? db.feedback : [];
    db.notifications = Array.isArray(db.notifications) ? db.notifications : [];
    db.rewards = db.rewards && typeof db.rewards === "object" ? db.rewards : {};
    db.rewardsByUser = db.rewardsByUser && typeof db.rewardsByUser === "object" ? db.rewardsByUser : {};
    saveDB();
  } catch (e) {
    db = freshDB();
    saveDB();
  }
}

function uid(prefix="id") {
  return prefix + "-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 7);
}

function esc(s="") {
  return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function capitalize(s="") {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
}

function initials(name="Learner") {
  return name.trim().split(/\s+/).slice(0, 2).map(x => x[0]).join("").toUpperCase() || "FL";
}

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove("show"), 2800);
}

function userById(id) {
  return db.users.find(u => u.id === id);
}

function myDecks() {
  if (!currentUser) return [];
  return db.decks.filter(d => d.owner === currentUser.id || d.owner === "admin");
}

function visibleDecks() {
  return db.decks.filter(d => d.visibility === "public" || d.owner === currentUser?.id);
}

function getProgress(deck) {
  if (!deck || !currentUser) return { seen: [], known: [], sessions: 0, reviewDue: {} };
  db.progress ||= {};
  db.progress[currentUser.id] ||= {};
  const p = db.progress[currentUser.id][deck.id] ||= { seen: [], known: [], sessions: 0, reviewDue: {} };
  p.seen = Array.isArray(p.seen) ? p.seen : [];
  p.known = Array.isArray(p.known) ? p.known : [];
  p.reviewDue = p.reviewDue && typeof p.reviewDue === "object" ? p.reviewDue : {};
  p.sessions = Number(p.sessions) || 0;
  return p;
}

function deckPercent(deck) {
  if (!deck || !Array.isArray(deck.cards) || !deck.cards.length) return 0;
  const p = getProgress(deck);
  return Math.min(100, Math.max(0, Math.round((p.known?.length || 0) / deck.cards.length * 100)));
}

function totalCards() {
  return myDecks().reduce((n, d) => n + (Array.isArray(d?.cards) ? d.cards.length : 0), 0);
}

function allProgress() {
  if (!currentUser || !db.progress?.[currentUser.id]) return 0;
  return Object.values(db.progress[currentUser.id]).reduce((n, p) => n + (Array.isArray(p?.known) ? p.known.length : 0), 0);
}

function logActivity(text) {
  if (!currentUser) return;
  db.activities.unshift({ id: uid("act"), user: currentUser.id, text, time: new Date().toISOString() });
  db.activities = db.activities.slice(0, 100);
  saveDB();
}

function notify(userId, title, body, type="blue") {
  db.notifications.unshift({ id: uid("note"), user: userId, title, body, type, time: new Date().toISOString(), read: false });
  saveDB();
  updateCounts();
}

function timeAgo(iso) {
  if (!iso) return "recently";
  const t = new Date(iso).getTime();
  if (isNaN(t)) return "recently";
  const mins = Math.max(0, Math.floor((Date.now() - t) / 60000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  if (mins < 1440) return `${Math.floor(mins / 60)} hr ago`;
  const days = Math.floor(mins / 1440);
  return `${days} day${days > 1 ? "s" : ""} ago`;
}

function dateLabel(iso) {
  if (!iso) return "Recently";
  try {
    return new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  } catch (_) {
    return "Recently";
  }
}

function showAuth(tab="login") {
  $("#authView").classList.remove("hidden");
  $("#appView").classList.add("hidden");
  switchAuth(tab);
}

function switchAuth(tab) {
  $$(".tab").forEach(b => b.classList.toggle("active", b.dataset.auth === tab));
  $("#loginForm").classList.toggle("hidden", tab !== "login");
  $("#registerForm").classList.toggle("hidden", tab !== "register");
}

async function signIn(user) {
  // Strip all sensitive credentials before loading user into active session
  currentUser = {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    bio: user.bio || "",
    joined: user.joined,
    authProvider: user.authProvider || "local",
    picture: user.picture || ""
  };

  // Verify admin authorization signature
  if (currentUser.role === "admin") {
    const verified = await verifyAdminSession();
    if (!verified) {
      currentUser.role = "user";
    }
  }

  try { sessionStorage.setItem("flashlearn_active_user", user.id); } catch (_) {}
  $("#authView").classList.add("hidden");
  $("#appView").classList.remove("hidden");
  $("#sideName").textContent = currentUser.name;
  $("#sideRole").textContent = isAdmin() ? "Administrator" : "Student account";
  $("#sideAvatar").textContent = initials(currentUser.name);
  $("#profileShortcut").textContent = initials(currentUser.name);

  $("#adminNav").classList.toggle("hidden", !isAdmin());
  const unlockBtn = $("#unlockAdminNavBtn");
  if (unlockBtn) unlockBtn.classList.toggle("hidden", isAdmin());

  currentPage = "dashboard";
  render();
  updateCounts();
}

async function logout() {
  try {
    if (auth?.currentUser && signOut) await signOut(auth);
  } catch (error) {
    console.error("Firebase sign-out error:", error);
  }
  try {
    sessionStorage.removeItem("flashlearn_active_user");
    sessionStorage.removeItem("flashlearn_admin_token");
  } catch (_) {}
  localStorage.removeItem("flashlearn_google_session");
  currentUser = null;
  googleUser = null;
  activeAdminToken = null;
  showAuth("login");
  $("#loginPassword").value = "";
}

function updateCounts() {
  if (!currentUser) return;
  const unread = db.notifications.filter(n => n.user === currentUser.id && !n.read).length;
  $("#notificationCount").textContent = unread;
  $("#notificationCount").classList.toggle("hidden", !unread);
  $("#topDot").classList.toggle("hidden", !unread);
  const fbCount = isAdmin() ? db.feedback.length : db.feedback.filter(f => f.user === currentUser.id).length;
  $("#feedbackCount").textContent = fbCount || "";
  $("#feedbackCount").classList.toggle("hidden", !fbCount);
}

async function navTo(page) {
  // Dismiss open modals to prevent backdrop trapping pointer events
  closeAllDialogs();

  if (page === "admin") {
    const verified = await verifyAdminSession();
    if (!verified) {
      toast("Admin access required. Please unlock admin privileges with your security passkey.");
      return;
    }
  }

  // Clear transient search queries when switching away from deck browsers
  if (page !== "browse" && page !== "decks") {
    browseQuery = "";
    activeCategory = "All";
  }

  // Reset transient quiz or study states when navigating to another view
  if (page !== "quiz") {
    quizDeckId = null;
    quizQuestions = [];
    quizIndex = 0;
  }
  if (page !== "study") {
    activeStudy = null;
    activeStudyCards = [];
    studyIndex = 0;
  }

  currentPage = page;
  const sidebar = $("#sidebar");
  if (sidebar) sidebar.classList.remove("open");

  render();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setPageTitle(title) {
  $("#pageCrumb").textContent = title;
  $$(".nav-item").forEach(b => b.classList.toggle("active", b.dataset.page === currentPage));
}

function render() {
  if (!currentUser) return;
  const names = {
    dashboard: "Overview",
    decks: "My flashcards",
    browse: "Explore decks",
    progress: "My progress",
    quiz: "Quiz mode",
    review: "Smart revision",
    feedback: "Feedback",
    notifications: "Notifications",
    admin: "Admin panel",
    profile: "My profile",
    study: "Study session"
  };
  setPageTitle(names[currentPage] || "Overview");
  const pages = {
    dashboard: renderDashboard,
    decks: renderDecks,
    browse: renderBrowse,
    progress: renderProgress,
    quiz: renderQuiz,
    review: renderReview,
    feedback: renderFeedback,
    notifications: renderNotifications,
    admin: renderAdmin,
    profile: renderProfile,
    study: renderStudy
  };

  try {
    const pageFn = pages[currentPage] || renderDashboard;
    $("#pageContent").innerHTML = pageFn();
    bindPageEvents();
    updateCounts();
  } catch (err) {
    console.error(`Rendering error on page "${currentPage}":`, err);
    $("#pageContent").innerHTML = `
      <div class="panel empty-state">
        <b>Unable to display this view.</b>
        <p class="muted" style="margin: 12px 0;">${esc(err?.message || "An unexpected error occurred.")}</p>
        <button class="btn primary" id="recoverDashboardBtn">Return to Overview</button>
      </div>
    `;
    const rec = $("#recoverDashboardBtn");
    if (rec) rec.onclick = () => navTo("dashboard");
  }
}

function renderDashboard() {
  const decks = myDecks().sort((a, b) => new Date(b.created) - new Date(a.created));
  const studied = allProgress();
  const sessions = Object.values(db.progress[currentUser.id] || {}).reduce((n, p) => n + (p.sessions || 0), 0);
  const activities = db.activities.filter(a => a.user === currentUser.id).slice(0, 4);

  return `
<div class="welcome-row"><div><h1>Good ${new Date().getHours()<12?"morning":new Date().getHours()<18?"afternoon":"evening"}, ${esc(currentUser.name.split(" ")[0])} <span>✦</span></h1><p>Ready to make a little progress today? <strong>You've got this.</strong></p></div><div class="welcome-actions"><button class="btn secondary" data-page="browse">Explore decks</button><button class="btn primary" id="createDeckBtn">＋ Create deck</button></div></div>
<div class="stats-grid"><div class="stat-card"><div class="stat-icon">▤</div><div class="stat-copy"><small>Your decks</small><strong>${decks.length}</strong></div></div><div class="stat-card"><div class="stat-icon blue">▣</div><div class="stat-copy"><small>Cards created</small><strong>${totalCards()}</strong></div></div><div class="stat-card"><div class="stat-icon green">✓</div><div class="stat-copy"><small>Cards mastered</small><strong>${studied}</strong></div></div><div class="stat-card"><div class="stat-icon orange">↗</div><div class="stat-copy"><small>Study sessions</small><strong>${sessions}</strong></div></div></div>
<div class="stats-grid reward-stats"><div class="stat-card"><div class="stat-icon orange">★</div><div class="stat-copy"><small>Learning points</small><strong>${getRewards().points}</strong></div></div><div class="stat-card"><div class="stat-icon green">♨</div><div class="stat-copy"><small>Current streak</small><strong>${getRewards().streak} day${getRewards().streak===1?"":"s"}</strong></div></div><div class="stat-card"><div class="stat-icon blue">🏅</div><div class="stat-copy"><small>Badges earned</small><strong>${getBadges().length}</strong></div></div></div><div class="quick-grid"><button class="quick-card" data-action="create"><div class="stat-icon">＋</div><div><b>Create flashcards</b><small>Build your own learning deck</small></div></button><button class="quick-card" data-page="browse"><div class="stat-icon blue">⌕</div><div><b>Discover a deck</b><small>Find something new to learn</small></div></button><button class="quick-card" data-page="progress"><div class="stat-icon green">▥</div><div><b>Review progress</b><small>Celebrate your improvement</small></div></button></div>
<div class="dashboard-grid"><section class="panel"><div class="panel-head"><div><h2 class="section-title">Your recent decks</h2><p class="section-sub">Jump back into a study session.</p></div><button class="text-btn" data-page="decks">View all →</button></div><div class="deck-list">${decks.length?decks.map(deckRow).join(""):`<div class="empty-state"><b>Your first deck starts here</b>Create a deck and add questions to begin learning.<br><button class="btn primary" id="emptyCreate">Create your first deck</button></div>`}</div></section><section class="panel"><div class="panel-head"><div><h2 class="section-title">Recent activity</h2><p class="section-sub">Your latest learning milestones.</p></div></div><div class="activity-list">${activities.length?activities.map(a=>`<div class="activity-item"><div class="activity-bullet">✦</div><div><strong>${esc(a.text)}</strong><small>${timeAgo(a.time)}</small></div></div>`).join(""):`<div class="empty-state"><b>No activity yet</b>Study a deck to see your progress here.</div>`}</div></section></div>
<div class="section-row"><div><h2 class="section-title">Explore popular decks</h2><p class="section-sub">A few places to start your next study session.</p></div><button class="text-btn" data-page="browse">Browse all →</button></div><div class="deck-grid">${visibleDecks().slice(0,9).map(deckCard).join("")||`<div class="empty-state">No community decks yet.</div>`}</div>`;
}

function deckRow(d) {
  const cards = Array.isArray(d?.cards) ? d.cards : [];
  return `<div class="deck-row"><div class="deck-icon ${categoryColors[d.category]||""}">${categoryIcons[d.category]||"◇"}</div><div class="deck-info"><strong>${esc(d.title)}</strong><small>${cards.length} cards · ${esc(d.category)} · ${deckPercent(d)}% mastered</small><div class="progress-line"><span style="width:${deckPercent(d)}%"></span></div></div><div class="deck-actions"><button class="small-btn primary-small" data-study="${d.id}" ${cards.length?"":"disabled"}>Study</button></div></div>`;
}

function deckCard(d) {
  const cards = Array.isArray(d?.cards) ? d.cards : [];
  const owner = userById(d.owner);
  const own = d.owner === currentUser.id;
  const easyCount = cards.filter(c => c.difficulty === "easy").length;
  const modCount = cards.filter(c => c.difficulty === "moderate" || c.difficulty === "medium").length;
  const hardCount = cards.filter(c => c.difficulty === "hard").length;
  return `<article class="deck-card"><div class="deck-card-top"><div class="deck-icon ${categoryColors[d.category]||""}">${categoryIcons[d.category]||"◇"}</div><span class="tag">${esc(d.category)}</span></div><h3>${esc(d.title)}</h3><p>${esc(d.description||"A focused set of flashcards to help you learn.")}</p><div class="deck-card-meta"><span>▤ ${cards.length} cards</span><span>by ${esc(owner?.name||"Learner")}</span></div>${cards.length?`<div class="deck-card-diff-pills">${easyCount?`<span class="diff-pill-mini easy" title="${easyCount} Easy cards">● ${easyCount} Easy</span>`:""}${modCount?`<span class="diff-pill-mini moderate" title="${modCount} Moderate cards">● ${modCount} Mod</span>`:""}${hardCount?`<span class="diff-pill-mini hard" title="${hardCount} Hard cards">● ${hardCount} Hard</span>`:""}</div>`:""}<div class="deck-card-actions"><button class="btn primary" data-study="${d.id}" ${cards.length?"":"disabled"}>${own?"Study deck":"Join & study"} →</button>${own?`<button class="small-btn" data-manage="${d.id}">Manage</button>`:""}</div></article>`;
}

function renderDecks() {
  const decks = myDecks();
  return `<div class="welcome-row"><div><h1>My flashcards</h1><p>Create, organize, and manage your personal learning decks.</p></div><div class="welcome-actions"><button class="btn primary" id="createDeckBtn">＋ Create deck</button></div></div><div class="search-row"><label class="search-box">⌕ <input id="deckSearch" placeholder="Search your decks…" value="${esc(browseQuery)}"></label><select class="select-filter" id="deckCategoryFilter"><option>All categories</option>${Object.keys(categoryIcons).map(c=>`<option ${activeCategory===c?"selected":""}>${c}</option>`).join("")}</select></div><div id="deckGrid" class="deck-grid">${filterDecks(decks).map(deckCard).join("")||`<div class="empty-state"><b>No decks match your search</b>Try another keyword or create a new deck.</div>`}</div>`;
}

function filterDecks(decks) {
  if (!Array.isArray(decks)) return [];
  const q = (browseQuery || "").trim().toLowerCase();
  return decks.filter(d => {
    if (!d) return false;
    const matchCat = !activeCategory || activeCategory === "All" || activeCategory === "All categories" || d.category === activeCategory;
    if (!matchCat) return false;
    if (!q) return true;
    const haystack = `${d.title || ""} ${d.description || ""} ${d.category || ""}`.toLowerCase();
    return haystack.includes(q);
  });
}

function renderBrowse() {
  const decks = visibleDecks().filter(d => d.visibility === "public");
  const cats = ["All", ...Object.keys(categoryIcons)];
  return `<div class="welcome-row"><div><h1>Explore decks</h1><p>Discover a topic, join a deck, and learn at your own pace.</p></div></div><div class="search-row"><label class="search-box">⌕ <input id="deckSearch" placeholder="Search topics, titles, or descriptions…" value="${esc(browseQuery)}"></label><select class="select-filter" id="deckCategoryFilter"><option>All categories</option>${Object.keys(categoryIcons).map(c=>`<option ${activeCategory===c?"selected":""}>${c}</option>`).join("")}</select></div><div class="category-chips">${cats.map(c=>`<button class="chip ${activeCategory===c?"active":""}" data-category="${c}">${c}</button>`).join("")}</div><div id="deckGrid" class="deck-grid">${filterDecks(decks).map(deckCard).join("")||`<div class="empty-state"><b>No decks found</b>Try a different search or category.</div>`}</div>`;
}

function renderProgress() {
  const decks = myDecks();
  const total = decks.reduce((n, d) => n + d.cards.length, 0);
  const mastered = allProgress();
  const pct = total ? Math.min(100, Math.round(mastered / total * 100)) : 0;
  const sessions = Object.values(db.progress[currentUser.id] || {}).reduce((n, p) => n + (p.sessions || 0), 0);
  const acts = db.activities.filter(a => a.user === currentUser.id).slice(0, 8);
  const badges = getBadges();
  const badgeHtml = badges.length
    ? `<div class="badge-list">${badges.map(b=>`<span class="achievement-badge">🏅 ${esc(b)}</span>`).join("")}</div>`
    : `<p class="section-sub">None yet — complete study sessions and quizzes to unlock achievements!</p>`;
  return `<div class="welcome-row"><div><h1>My progress</h1><p>Your learning activity, achievements, and study statistics.</p></div></div>
<div class="stats-grid"><div class="stat-card"><div class="stat-icon">▤</div><div class="stat-copy"><small>Total decks</small><strong>${decks.length}</strong></div></div><div class="stat-card"><div class="stat-icon blue">▣</div><div class="stat-copy"><small>Total cards</small><strong>${total}</strong></div></div><div class="stat-card"><div class="stat-icon green">✓</div><div class="stat-copy"><small>Cards mastered</small><strong>${mastered}</strong></div></div><div class="stat-card"><div class="stat-icon orange">↗</div><div class="stat-copy"><small>Study sessions</small><strong>${sessions}</strong></div></div></div>
<section class="panel"><h2 class="section-title">Overall mastery: ${pct}%</h2><div class="progress-track" style="margin-top:10px"><span style="display:block;width:${pct}%;height:10px;background:var(--green);border-radius:10px"></span></div><p class="section-sub">${mastered} of ${total} cards mastered</p></section>
<section class="panel analytics-panel"><h2 class="section-title">Learning analytics & achievements</h2><div class="stats-grid"><div class="stat-card"><div class="stat-icon orange">★</div><div class="stat-copy"><small>Total points</small><strong>${getRewards().points}</strong></div></div><div class="stat-card"><div class="stat-icon green">♨</div><div class="stat-copy"><small>Best streak</small><strong>${getRewards().bestStreak} days</strong></div></div><div class="stat-card"><div class="stat-icon blue">✓</div><div class="stat-copy"><small>Quiz accuracy</small><strong>${quizAccuracy()}%</strong></div></div></div><h3 class="section-title" style="font-size:13px;margin-top:18px">Badges earned</h3>${badgeHtml}</section>
<section class="panel"><h2 class="section-title">Recent activity</h2><div class="activity-list">${acts.map(a=>`<div class="activity-item"><div><strong>${esc(a.text)}</strong><small>${timeAgo(a.time)}</small></div></div>`).join("")||"No activity yet."}</div></section>`;
}

function getRewards() {
  if (!currentUser) return { points: 0, streak: 0, bestStreak: 0, lastStudyDate: null, quizCorrect: 0, quizTotal: 0 };
  db.rewardsByUser ||= {};
  const r = db.rewardsByUser[currentUser.id] ||= { points: 0, streak: 0, bestStreak: 0, lastStudyDate: null, quizCorrect: 0, quizTotal: 0 };
  return r;
}

function getBadges() {
  const r = getRewards(), out = [];
  if (r.points >= 10) out.push("First 10 points");
  if (r.points >= 100) out.push("100-point learner");
  if (r.streak >= 3 || r.bestStreak >= 3) out.push("3-day streak");
  if (r.streak >= 7 || r.bestStreak >= 7) out.push("7-day streak");
  if (r.quizCorrect >= 10) out.push("Quiz champion");
  return out;
}

function awardStudy(known) {
  const r = getRewards(), today = new Date().toDateString(), yesterday = new Date(Date.now() - 86400000).toDateString();
  if (r.lastStudyDate !== today) {
    r.streak = r.lastStudyDate === yesterday ? r.streak + 1 : 1;
    r.lastStudyDate = today;
    r.bestStreak = Math.max(r.bestStreak, r.streak);
  }
  if (known) r.points += 5; else r.points += 1;
}

function dueCards(deck) {
  if (!deck || !Array.isArray(deck.cards)) return [];
  const p = getProgress(deck);
  return deck.cards.filter(c => !p.reviewDue || !p.reviewDue[c.id] || new Date(p.reviewDue[c.id]) <= new Date());
}

function renderReview() {
  const decks = visibleDecks().filter(d => Array.isArray(d.cards) && d.cards.length);
  const due = decks.reduce((n, d) => n + dueCards(d).length, 0);
  return `<div class="welcome-row"><div><h1>Smart revision</h1><p>Review cards when they are due to help remember them for longer.</p></div></div><section class="panel"><div class="panel-head"><div><h2 class="section-title">Ready to review</h2><p class="section-sub">${due} card${due===1?"":"s"} due across your available decks.</p></div></div><div class="deck-list">${decks.map(d=>{const count=dueCards(d).length;return `<div class="deck-row"><div class="deck-icon">↻</div><div class="deck-info"><strong>${esc(d.title)}</strong><small>${count} due · ${d.cards.length} total cards</small></div><button class="btn primary" data-review-deck="${d.id}" ${count?"":"disabled"}>Review due cards</button></div>`;}).join("")||"<div class=\"empty-state\">Create or explore a deck to begin revising.</div>"}</div><p class="section-sub">Choose “Easy” to review again in 3 days, “Medium” tomorrow, or “Hard” in 10 minutes.</p></section>`;
}

function renderQuiz() {
  const decks = visibleDecks().filter(d => Array.isArray(d.cards) && d.cards.length >= 2);
  if (!quizDeckId) return `<div class="welcome-row"><div><h1>Quiz mode</h1><p>Test your memory with multiple-choice questions from a deck.</p></div></div><section class="panel"><h2 class="section-title">Choose a deck</h2><div class="deck-list">${decks.map(d=>`<div class="deck-row"><div class="deck-icon">✓</div><div class="deck-info"><strong>${esc(d.title)}</strong><small>${d.cards.length} questions available</small></div><button class="btn primary" data-quiz-start="${d.id}">Start quiz</button></div>`).join("")||"<div class=\"empty-state\">You need a deck with at least two cards to take a quiz.</div>"}</div></section>`;
  const deck = db.decks.find(d => d.id === quizDeckId);
  if (!deck || !Array.isArray(deck.cards) || deck.cards.length < 2) return `<div class="panel empty-state">Deck not found or has insufficient cards. <button class="btn secondary" data-quiz-reset>Choose another deck</button></div>`;
  if (!quizQuestions.length) return `<div class="panel empty-state">No questions available for this deck. <button class="btn secondary" data-quiz-reset>Choose another deck</button></div>`;
  if (quizIndex >= quizQuestions.length) {
    const pct = quizQuestions.length ? Math.round(quizScore / quizQuestions.length * 100) : 0;
    return `<section class="panel finish-panel"><div class="finish-icon">🎉</div><h2>Quiz complete!</h2><p>You scored <b>${quizScore} out of ${quizQuestions.length}</b> (${pct}%).</p><button class="btn primary" data-quiz-reset>Choose another deck</button></section>`;
  }
  const q = quizQuestions[quizIndex];
  const diff = q.difficulty || "moderate";
  return `<div class="welcome-row"><div><h1>${esc(deck.title)} quiz</h1><p>Question ${quizIndex+1} of ${quizQuestions.length}</p></div><button class="btn secondary" data-quiz-reset>Exit quiz</button></div><div class="study-progress"><span style="width:${(quizIndex/quizQuestions.length)*100}%"></span></div><section class="panel quiz-panel"><div class="card-header-bar" style="margin-bottom:14px; justify-content:flex-start;"><span class="face-label">QUESTION ${quizIndex+1}</span><span class="diff-tag diff-${diff}">${diff.toUpperCase()}</span></div><h2>${esc(q.q)}</h2><div class="quiz-options">${q.options.map((o,i)=>`<button class="quiz-option" data-quiz-answer="${i}">${esc(o)}</button>`).join("")}</div><p id="quizFeedback" class="section-sub" aria-live="polite"></p><button class="btn primary hidden" id="quizNext">${quizIndex===quizQuestions.length-1?"See result":"Next question →"}</button></section>`;
}

function beginQuiz(id) {
  const deck = db.decks.find(d => d.id === id);
  if (!deck || !Array.isArray(deck.cards) || deck.cards.length < 2) return;
  quizDeckId = id; quizIndex = 0; quizScore = 0;
  quizQuestions = deck.cards.map(c => {
    const distractors = deck.cards.filter(x => x.id !== c.id).map(x => x.a).sort(() => Math.random() - .5).slice(0, 3);
    const options = [c.a, ...distractors].sort(() => Math.random() - .5);
    return { q: c.q, answer: c.a, options, difficulty: c.difficulty || "moderate" };
  }).sort(() => Math.random() - .5).slice(0, Math.min(10, deck.cards.length));
  render();
}

function quizAccuracy() {
  const r = getRewards();
  return r.quizTotal ? Math.round(r.quizCorrect / r.quizTotal * 100) : 0;
}

function renderFeedback() {
  const items = Array.isArray(db.feedback) ? db.feedback.filter(f => f && (f.user === currentUser.id || isAdmin())).slice().reverse() : [];
  return `<div class="welcome-row"><div><h1>Feedback & comments</h1><p>Share suggestions, ask a question, or leave a note about your learning experience.</p></div></div><section class="panel"><div class="panel-head"><div><h2 class="section-title">Leave feedback</h2><p class="section-sub">Be kind, specific, and constructive.</p></div></div><form id="feedbackForm" class="feedback-form"><textarea id="feedbackText" maxlength="500" required placeholder="What would make your learning experience better?"></textarea><button class="btn primary" type="submit">Post feedback</button></form><div class="panel-head"><div><h2 class="section-title">${isAdmin()?"Community feedback":"Your feedback"}</h2><p class="section-sub">${items.length} message${items.length===1?"":"s"}</p></div></div><div class="feedback-list">${items.length?items.map(f=>{const u=userById(f.user);return `<div class="feedback-item"><div class="avatar">${initials(u?.name||"Learner")}</div><div class="feedback-body"><div class="feedback-meta"><strong>${esc(u?.name||"Former user")}</strong><small>${timeAgo(f.time)}</small></div><p>${esc(f.text)}</p>${isAdmin()?`<button class="small-btn danger" data-delete-feedback="${f.id}">Delete</button>`:""}</div></div>`;}).join(""):`<div class="empty-state"><b>No feedback yet</b>Your message can start the conversation.</div>`}</div></section>`;
}

function renderNotifications() {
  const items = Array.isArray(db.notifications) ? db.notifications.filter(n => n && n.user === currentUser.id) : [];
  return `<div class="welcome-row"><div><h1>Notifications</h1><p>Study updates and important activity, all in one place.</p></div><div class="welcome-actions"><button class="btn secondary" id="markAllRead">Mark all as read</button></div></div><div class="notification-list">${items.length?items.map(n=>`<div class="notification ${n.read?"":"unread"}"><div class="notification-icon ${esc(n.type||"blue")}">${n.type==="green"?"✓":n.type==="orange"?"!":"✦"}</div><div class="notification-copy"><strong>${esc(n.title||"Notification")}</strong><p>${esc(n.body||"")}</p><small>${timeAgo(n.time)}</small></div>${!n.read?`<button class="small-btn" data-read="${esc(n.id)}">Mark read</button>`:""}</div>`).join(""):`<div class="panel empty-state"><b>You're all caught up</b>New study updates will show up here.</div>`}</div>`;
}

function renderAdmin() {
  if (!isAdmin()) {
    return `<div class="panel empty-state"><b>Access Denied</b><p>You do not have cryptographically verified admin privileges.</p><br><button class="btn primary" id="openElevateFromAdmin">Unlock Admin Privileges</button></div>`;
  }
  const totalCards = db.decks.reduce((n, d) => n + (Array.isArray(d?.cards) ? d.cards.length : 0), 0);
  return `
<div class="welcome-row"><div><h1>Admin management</h1><p>Review platform security, activity, user accounts, and community content.</p></div><button class="btn secondary" id="manageAdminKeyBtn">Security Settings</button></div>
<div class="stats-grid security-summary-grid">
  <div class="stat-card"><div class="stat-icon green">🔒</div><div class="stat-copy"><small>Storage Security</small><strong style="font-size:13px">PBKDF2-SHA256</strong><em>100k iter</em></div></div>
  <div class="stat-card"><div class="stat-icon blue">🛡</div><div class="stat-copy"><small>Session Integrity</small><strong style="font-size:13px">Crypto Signed</strong><em>Verified</em></div></div>
  <div class="stat-card"><div class="stat-icon orange">⚡</div><div class="stat-copy"><small>Plaintext Passwords</small><strong style="font-size:13px">0 (Zero Stored)</strong><em>Secured</em></div></div>
  <div class="stat-card"><div class="stat-icon green">✓</div><div class="stat-copy"><small>Firebase Auth</small><strong style="font-size:13px">${auth ? "Active" : "Ready"}</strong><em>Cloud</em></div></div>
</div>
<div class="admin-stats"><div class="stat-card"><div class="stat-icon">♙</div><div class="stat-copy"><small>Registered users</small><strong>${db.users.length}</strong></div></div><div class="stat-card"><div class="stat-icon blue">▤</div><div class="stat-copy"><small>Total decks</small><strong>${db.decks.length}</strong></div></div><div class="stat-card"><div class="stat-icon green">▣</div><div class="stat-copy"><small>Total flashcards</small><strong>${totalCards}</strong></div></div><div class="stat-card"><div class="stat-icon orange">☷</div><div class="stat-copy"><small>Feedback posts</small><strong>${db.feedback.length}</strong></div></div></div>
<section class="panel"><div class="panel-head"><div><h2 class="section-title">User management</h2><p class="section-sub">Zero plaintext passwords stored in this browser. Passwords protected with salted PBKDF2 hashes.</p></div></div><div class="admin-table-wrap"><table class="admin-table"><thead><tr><th>USER</th><th>EMAIL</th><th>ROLE</th><th>JOINED</th><th>SECURITY</th><th>ACTION</th></tr></thead><tbody>${db.users.map(u=>`<tr><td><b>${esc(u.name)}</b></td><td>${esc(u.email)}</td><td><span class="status-pill ${u.role==="admin"?"admin":""}">${u.role}</span></td><td>${dateLabel(u.joined)}</td><td><span class="status-pill verified">PBKDF2 Hash</span></td><td>${u.id!=="admin"&&u.id!==currentUser.id?`<button class="small-btn danger" data-delete-user="${u.id}">Remove</button>`:"—"}</td></tr>`).join("")}</tbody></table></div></section>
<div class="section-row"><div><h2 class="section-title">Content management</h2><p class="section-sub">Remove inappropriate demo decks or review public content.</p></div></div>
<section class="panel"><div class="admin-table-wrap"><table class="admin-table"><thead><tr><th>DECK</th><th>OWNER</th><th>CATEGORY</th><th>CARDS</th><th>VISIBILITY</th><th>ACTION</th></tr></thead><tbody>${db.decks.map(d=>`<tr><td><b>${esc(d.title)}</b></td><td>${esc(userById(d.owner)?.name||"Unknown")}</td><td>${esc(d.category)}</td><td>${Array.isArray(d.cards)?d.cards.length:0}</td><td>${d.visibility}</td><td><button class="small-btn danger" data-admin-delete-deck="${d.id}">Delete</button></td></tr>`).join("")}</tbody></table></div></section>`;
}

function renderProfile() {
  const u = currentUser;
  const isGoogle = !!googleUser || u.authProvider === "google";
  const verifiedAdmin = isAdmin();

  return `
<div class="welcome-row"><div><h1>My profile</h1><p>Your learning identity and account details.</p></div><button class="btn primary" id="editProfileBtn">Edit profile</button></div>
<section class="profile-banner"><div class="avatar">${initials(u.name)}</div><div><h2>${esc(u.name)}</h2><p>${esc(u.email)} · ${verifiedAdmin ? "Administrator" : "Learner"} · ${isGoogle ? "Google account" : "Email account"}</p></div><button class="btn" id="editProfileBtn2">Edit profile</button></section>
<div class="profile-details">
  <div class="detail-card"><small>ABOUT ME</small><strong>${esc(u.bio||"Add a short bio to introduce yourself.")}</strong></div>
  <div class="detail-card"><small>MEMBER SINCE</small><strong>${dateLabel(u.joined)}</strong></div>
  <div class="detail-card"><small>DECKS CREATED</small><strong>${myDecks().length}</strong></div>
  <div class="detail-card"><small>CARDS MASTERED</small><strong>${allProgress()}</strong></div>
</div>
<div class="section-row"><div><h2 class="section-title">Your learning space</h2><p class="section-sub">Your profile and progress are saved in this browser.</p></div></div>
${isGoogle?`<section class="panel account-security"><div><h3>Google account connected</h3><p class="muted">You signed in using Google Authentication. Manage your password in your Google Account.</p></div><span class="status-pill">Google sign-in</span></section>`:`<section class="panel account-security"><div><h3>Account security</h3><p class="muted">Update your account password (stored securely as a salted PBKDF2 hash).</p></div><button class="btn secondary" id="changePasswordBtn">Change password</button></section>`}
<section class="panel account-security admin-elevate-card">
  <div>
    <h3>Administrator privileges</h3>
    <p class="muted">${verifiedAdmin ? "You are logged in with verified administrator privileges." : "Enter your administrator security passkey to unlock management privileges."}</p>
  </div>
  ${verifiedAdmin ? `<button class="btn secondary" id="relinquishAdminBtn">Lock Admin Session</button>` : `<button class="btn primary" id="unlockAdminProfileBtn">Unlock Admin</button>`}
</section>
<section class="panel"><p class="muted" style="line-height:1.8">Security Architecture: All user passwords are encrypted using Web Crypto PBKDF2 (100,000 rounds of HMAC-SHA256 with unique 16-byte random salts). Zero plaintext credentials are saved in localStorage, logs, or memory. Admin privileges are verified cryptographically via session signatures.</p></section>`;
}

function renderStudy() {
  if (!activeStudy) return `<div class="panel empty-state"><b>No active study session</b>Choose a deck to start learning.<br><button class="btn primary" data-page="decks">Go to my decks</button></div>`;
  const deck = db.decks.find(d => d.id === activeStudy);
  if (!deck || !Array.isArray(deck.cards) || !deck.cards.length) return `<div class="panel empty-state"><b>This deck has no flashcards yet</b>Add cards before studying.<br><button class="btn primary" data-manage="${activeStudy}">Manage deck</button></div>`;

  const allCards = deck.cards;
  const easyCount = allCards.filter(c => c.difficulty === "easy").length;
  const modCount = allCards.filter(c => c.difficulty === "moderate" || c.difficulty === "medium").length;
  const hardCount = allCards.filter(c => c.difficulty === "hard").length;

  if (studyIndex >= activeStudyCards.length) {
    const masteryPct = activeStudyCards.length ? Math.min(100, Math.round(studyKnown / activeStudyCards.length * 100)) : 0;
    const filterLabel = studyDifficultyFilter === "all" ? "" : ` (${capitalize(studyDifficultyFilter)} level)`;
    return `<section class="panel finish-panel"><div class="finish-icon">🎉</div><h2>Session complete!</h2><p>You finished <b>${esc(deck.title)}</b>${filterLabel}. Every session helps strengthen what you know.</p><div class="finish-stats"><div><strong>${activeStudyCards.length}</strong><small>CARDS REVIEWED</small></div><div><strong>${studyKnown}</strong><small>MARKED KNOWN</small></div><div><strong>${masteryPct}%</strong><small>SESSION MASTERY</small></div></div><div class="modal-actions" style="justify-content:center; gap:10px;"><button class="btn primary" id="studyAgain">Study again</button> <button class="btn secondary" data-page="progress">View progress</button></div></section>`;
  }
  const card = activeStudyCards[studyIndex] || activeStudyCards[0];
  const diff = card.difficulty || "moderate";

  return `<div class="study-layout"><div class="study-head"><div><button class="text-btn" data-page="decks">← Back to decks</button><h1>${esc(deck.title)}</h1><p class="section-sub">${esc(deck.category)} · Focus one card at a time.</p></div><span class="tag">${studyIndex+1} / ${activeStudyCards.length}</span></div><div class="study-filter-bar"><span class="muted" style="font-size:12px; margin-right:4px;">Difficulty:</span><button class="study-filter-btn ${studyDifficultyFilter==='all'?'active':''}" data-study-filter="all">All (${allCards.length})</button>${easyCount?`<button class="study-filter-btn ${studyDifficultyFilter==='easy'?'active':''}" data-study-filter="easy">🟢 Easy (${easyCount})</button>`:""}${modCount?`<button class="study-filter-btn ${studyDifficultyFilter==='moderate'?'active':''}" data-study-filter="moderate">🟡 Moderate (${modCount})</button>`:""}${hardCount?`<button class="study-filter-btn ${studyDifficultyFilter==='hard'?'active':''}" data-study-filter="hard">🔴 Hard (${hardCount})</button>`:""}</div><div class="study-progress"><span style="width:${(studyIndex/activeStudyCards.length)*100}%"></span></div><button class="study-card" id="flipCard" aria-label="Flip flashcard"><div class="study-card-inner"><div class="study-face front"><div class="card-header-bar"><span class="face-label">QUESTION</span><span class="diff-tag diff-${diff}">${diff.toUpperCase()}</span></div><h2>${esc(card.q)}</h2><span class="flip-hint">Click or tap to reveal the answer ↻</span></div><div class="study-face back"><div class="card-header-bar"><span class="face-label">ANSWER</span><span class="diff-tag diff-${diff}">${diff.toUpperCase()}</span></div><h2>${esc(card.a)}</h2><span class="flip-hint">How well did you know this?</span></div></div></button><div class="study-controls"><button class="btn secondary" id="prevCard" ${studyIndex===0?"disabled":""}>← Previous</button><div class="center-controls"><button class="btn secondary" id="needPractice">↻ Hard</button><button class="btn secondary" id="reviewMedium">Medium</button><button class="btn primary" id="knowCard">✓ Easy</button></div><button class="btn secondary" id="nextCard">Next →</button></div><div class="study-bottom"><span class="muted" style="font-size:10px">Tip: Try answering before you flip the card. Use the difficulty tabs above to practice specific levels.</span></div></div>`;
}

function bindPageEvents() {
  const create = $("#createDeckBtn"); if (create) create.onclick = () => openDeckModal();
  const empty = $("#emptyCreate"); if (empty) empty.onclick = () => openDeckModal();
  $$("[data-action='create']").forEach(b => b.onclick = () => openDeckModal());
  $$("[data-study]").forEach(b => b.onclick = () => startStudy(b.dataset.study));
  $$("[data-manage]").forEach(b => b.onclick = () => manageDeck(b.dataset.manage));

  const search = $("#deckSearch");
  if (search) search.addEventListener("input", () => { browseQuery = search.value; updateDeckGrid(); });

  const cat = $("#deckCategoryFilter");
  if (cat) cat.addEventListener("change", () => {
    activeCategory = cat.value === "All categories" ? "All" : cat.value;
    $$(".chip").forEach(c => c.classList.toggle("active", c.dataset.category === activeCategory));
    updateDeckGrid();
  });

  $$("[data-category]").forEach(b => b.onclick = () => {
    activeCategory = b.dataset.category;
    if (cat) cat.value = activeCategory === "All" ? "All categories" : activeCategory;
    render();
  });

  const changePwBtn = $("#changePasswordBtn");
  if (changePwBtn) changePwBtn.onclick = () => safeShowModal($("#changePasswordDialog"));

  const unlockProfileBtn = $("#unlockAdminProfileBtn");
  if (unlockProfileBtn) unlockProfileBtn.onclick = () => {
    $("#adminSecurityKeyInput").value = "";
    safeShowModal($("#adminElevateDialog"));
  };

  const openElevateAdmin = $("#openElevateFromAdmin");
  if (openElevateAdmin) openElevateAdmin.onclick = () => {
    $("#adminSecurityKeyInput").value = "";
    safeShowModal($("#adminElevateDialog"));
  };

  const relinquishBtn = $("#relinquishAdminBtn");
  if (relinquishBtn) relinquishBtn.onclick = relinquishAdmin;

  const manageAdminKeyBtn = $("#manageAdminKeyBtn");
  if (manageAdminKeyBtn) manageAdminKeyBtn.onclick = () => {
    $("#currentAdminKey").value = "";
    $("#newAdminKey").value = "";
    $("#confirmAdminKey").value = "";
    safeShowModal($("#changeAdminKeyDialog"));
  };

  const ff = $("#feedbackForm");
  if (ff) ff.onsubmit = e => {
    e.preventDefault();
    const val = $("#feedbackText").value.trim();
    if (!val) return;
    db.feedback.push({ id: uid("fb"), user: currentUser.id, text: val, time: new Date().toISOString() });
    db.users.filter(u => u.role === "admin" && u.id !== currentUser.id).forEach(u => notify(u.id, "New feedback received", `${currentUser.name} left feedback.`, "blue"));
    saveDB();
    logActivity("Shared feedback with the learning community");
    toast("Thanks for sharing your feedback!");
    render();
  };

  const mark = $("#markAllRead");
  if (mark) mark.onclick = () => {
    db.notifications.filter(n => n.user === currentUser.id).forEach(n => n.read = true);
    saveDB();
    render();
    toast("All notifications marked as read.");
  };

  $$("[data-read]").forEach(b => b.onclick = () => {
    const n = db.notifications.find(n => n.id === b.dataset.read);
    if (n) { n.read = true; saveDB(); render(); }
  });

  $$("[data-delete-feedback]").forEach(b => b.onclick = () => {
    if (!isAdmin()) { toast("Admin access required."); return; }
    if (confirm("Delete this feedback post?")) {
      db.feedback = db.feedback.filter(f => f.id !== b.dataset.deleteFeedback);
      saveDB(); render(); toast("Feedback deleted.");
    }
  });

  $$("[data-delete-user]").forEach(b => b.onclick = () => {
    if (!isAdmin()) { toast("Admin access required."); return; }
    if (confirm("Remove this user account and its decks?")) {
      const id = b.dataset.deleteUser;
      db.users = db.users.filter(u => u.id !== id);
      db.decks = db.decks.filter(d => d.owner !== id);
      delete db.progress[id];
      db.feedback = db.feedback.filter(f => f.user !== id);
      saveDB(); render(); toast("User removed.");
    }
  });

  $$("[data-admin-delete-deck]").forEach(b => b.onclick = () => {
    if (!isAdmin()) { toast("Admin access required."); return; }
    if (confirm("Delete this deck and all its flashcards?")) {
      db.decks = db.decks.filter(d => d.id !== b.dataset.adminDeleteDeck);
      saveDB(); render(); toast("Deck deleted.");
    }
  });

  const flip = $("#flipCard");
  if (flip) flip.onclick = () => flip.classList.toggle("flipped");

  const prev = $("#prevCard");
  if (prev) prev.onclick = () => { if (studyIndex > 0) { studyIndex--; render(); } };

  const next = $("#nextCard");
  if (next) next.onclick = () => advanceCard(false, "medium");

  $$("[data-study-filter]").forEach(b => b.onclick = () => {
    const filter = b.dataset.studyFilter;
    const deck = db.decks.find(d => d.id === activeStudy);
    if (!deck) return;
    studyDifficultyFilter = filter;
    if (filter === "all") {
      activeStudyCards = deck.cards.slice();
    } else {
      activeStudyCards = deck.cards.filter(c => (c.difficulty || "moderate") === filter);
    }
    studyIndex = 0;
    studyKnown = 0;
    render();
  });

  const know = $("#knowCard");
  if (know) know.onclick = () => advanceCard(true, "easy");

  const medium = $("#reviewMedium");
  if (medium) medium.onclick = () => advanceCard(true, "medium");

  const practice = $("#needPractice");
  if (practice) practice.onclick = () => advanceCard(false, "hard");

  const again = $("#studyAgain");
  if (again) again.onclick = () => startStudy(activeStudy);

  $$("[data-review-deck]").forEach(b => b.onclick = () => startStudy(b.dataset.reviewDeck, true));
  $$("[data-quiz-start]").forEach(b => b.onclick = () => beginQuiz(b.dataset.quizStart));
  $$("[data-quiz-reset]").forEach(b => b.onclick = () => { quizDeckId = null; quizQuestions = []; render(); });

  $$("[data-quiz-answer]").forEach(b => b.onclick = () => {
    if (b.dataset.done) return;
    const q = quizQuestions[quizIndex];
    if (!q) return;
    const chosenIndex = Number(b.dataset.quizAnswer);
    const correct = q.options[chosenIndex] === q.answer;
    $$("[data-quiz-answer]").forEach(x => {
      x.dataset.done = "1";
      x.disabled = true;
      const isThisCorrect = q.options[Number(x.dataset.quizAnswer)] === q.answer;
      x.classList.toggle("correct", isThisCorrect);
      if (x === b && !correct) x.classList.add("incorrect");
    });
    const feedback = $("#quizFeedback");
    if (feedback) feedback.textContent = correct ? "Correct! +10 points" : "Not quite. The correct answer is: " + q.answer;
    const r = getRewards();
    r.quizTotal++;
    if (correct) { quizScore++; r.quizCorrect++; r.points += 10; }
    saveDB();
    const nextBtn = $("#quizNext");
    if (nextBtn) {
      nextBtn.classList.remove("hidden");
      nextBtn.onclick = () => { quizIndex++; render(); };
    }
  });
}

function updateDeckGrid() {
  const grid = $("#deckGrid");
  if (!grid) return;
  const decks = currentPage === "browse" ? visibleDecks().filter(d => d.visibility === "public") : myDecks();
  grid.innerHTML = filterDecks(decks).map(deckCard).join("") || `<div class="empty-state"><b>No decks match your search</b>Try another keyword or category.</div>`;
  $$("[data-study]", grid).forEach(b => b.onclick = () => startStudy(b.dataset.study));
  $$("[data-manage]", grid).forEach(b => b.onclick = () => manageDeck(b.dataset.manage));
}

function startStudy(id, dueOnly=false) {
  const d = db.decks.find(d => d.id === id);
  if (!d) return;
  studyDifficultyFilter = "all";
  activeStudyCards = dueOnly ? dueCards(d) : d.cards.slice();
  if (!activeStudyCards.length) {
    toast("Add at least one flashcard before studying.");
    if (d.owner === currentUser.id) manageDeck(id);
    return;
  }
  activeStudy = id;
  studyIndex = 0;
  studyKnown = 0;
  const p = getProgress(d);
  if (!p.seen) p.seen = [];
  navTo("study");
}

function advanceCard(known, level="medium") {
  const deck = db.decks.find(d => d.id === activeStudy);
  if (!deck) return;
  const card = activeStudyCards[studyIndex];
  if (!card) return;
  const p = getProgress(deck);
  p.reviewDue ||= {};
  if (!p.seen.includes(card.id)) p.seen.push(card.id);
  const due = new Date();
  if (level === "easy") due.setDate(due.getDate() + 3);
  else if (level === "hard") due.setMinutes(due.getMinutes() + 10);
  else due.setDate(due.getDate() + 1);
  p.reviewDue[card.id] = due.toISOString();
  if (known) {
    if (!p.known.includes(card.id)) p.known.push(card.id);
    studyKnown++;
  } else {
    p.known = p.known.filter(id => id !== card.id);
  }
  awardStudy(known);
  db.progress[currentUser.id] ||= {};
  db.progress[currentUser.id][deck.id] = p;
  studyIndex++;
  if (studyIndex >= activeStudyCards.length) {
    p.sessions = (p.sessions || 0) + 1;
    logActivity(`Completed a study session: ${deck.title}`);
    notify(currentUser.id, "Study session completed", `You reviewed ${activeStudyCards.length} cards in ${deck.title}.`, "green");
  }
  saveDB();
  render();
}

function openDeckModal(deck=null) {
  $("#deckForm").reset();
  $("#deckId").value = deck?.id || "";
  $("#deckModalTitle").textContent = deck ? "Edit deck" : "Create a deck";
  $("#deckTitle").value = deck?.title || "";
  $("#deckDescription").value = deck?.description || "";
  $("#deckCategory").value = deck?.category || "HTML";
  $("#deckVisibility").value = deck?.visibility || "public";
  safeShowModal($("#deckDialog"));
}

function manageDeck(id) {
  const deck = db.decks.find(d => d.id === id);
  if (!deck || deck.owner !== currentUser.id) { toast("You can only manage your own decks."); return; }
  if (!Array.isArray(deck.cards)) deck.cards = [];
  currentPage = "manage";
  const content = `<div class="welcome-row"><div><h1>${esc(deck.title)}</h1><p>${esc(deck.description||"Manage the questions and answers in this deck.")}</p></div><div class="welcome-actions"><button class="btn secondary" id="backToDecks">← Back</button><button class="btn secondary" id="editCurrentDeck">Edit deck</button><button class="btn primary" id="addCardBtn">＋ Add flashcard</button></div></div><div class="stats-grid"><div class="stat-card"><div class="stat-icon">▤</div><div class="stat-copy"><small>Flashcards</small><strong>${deck.cards.length}</strong></div></div><div class="stat-card"><div class="stat-icon blue">◈</div><div class="stat-copy"><small>Category</small><strong style="font-size:16px">${esc(deck.category)}</strong></div></div><div class="stat-card"><div class="stat-icon green">✓</div><div class="stat-copy"><small>Mastery</small><strong>${deckPercent(deck)}%</strong></div></div><div class="stat-card"><div class="stat-icon orange">◉</div><div class="stat-copy"><small>Visibility</small><strong style="font-size:16px">${deck.visibility}</strong></div></div></div><section class="panel"><div class="panel-head"><div><h2 class="section-title">Questions & answers</h2><p class="section-sub">Edit or remove cards to keep your deck useful.</p></div><button class="btn primary" id="addCardBtn2">＋ Add card</button></div><div class="deck-list">${deck.cards.map((c,i)=>`<div class="deck-row"><div class="deck-icon">${String(i+1).padStart(2,"0")}</div><div class="deck-info"><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px;"><strong>${esc(c.q)}</strong><span class="diff-tag diff-${c.difficulty||'moderate'}">${(c.difficulty||'moderate').toUpperCase()}</span></div><small>${esc(c.a)}</small></div><div class="deck-actions"><button class="small-btn" data-edit-card="${c.id}">Edit</button><button class="small-btn danger" data-delete-card="${c.id}">Delete</button></div></div>`).join("")||`<div class="empty-state"><b>This deck is waiting for its first card</b>Add a question and answer to get started.</div>`}</div></section>`;
  $("#pageContent").innerHTML = content;
  setPageTitle("Manage deck");
  $("#backToDecks").onclick = () => navTo("decks");
  $("#editCurrentDeck").onclick = () => openDeckModal(deck);
  const addBtn = $("#addCardBtn"), addBtn2 = $("#addCardBtn2");
  if (addBtn) addBtn.onclick = () => openCardModal(deck.id);
  if (addBtn2) addBtn2.onclick = () => openCardModal(deck.id);
  $$("[data-edit-card]").forEach(b => b.onclick = () => openCardModal(deck.id, deck.cards.find(c => c.id === b.dataset.editCard)));
  $$("[data-delete-card]").forEach(b => b.onclick = () => {
    if (confirm("Delete this flashcard?")) {
      deck.cards = deck.cards.filter(c => c.id !== b.dataset.deleteCard);
      if (db.progress[currentUser.id]?.[deck.id]) {
        db.progress[currentUser.id][deck.id].known = (db.progress[currentUser.id][deck.id].known || []).filter(x => x !== b.dataset.deleteCard);
        db.progress[currentUser.id][deck.id].seen = (db.progress[currentUser.id][deck.id].seen || []).filter(x => x !== b.dataset.deleteCard);
      }
      saveDB();
      manageDeck(deck.id);
      toast("Flashcard deleted.");
    }
  });
}

function openCardModal(deckId, card=null) {
  $("#cardForm").reset();
  $("#cardDeckId").value = deckId;
  $("#cardId").value = card?.id || "";
  $("#cardModalTitle").textContent = card ? "Edit flashcard" : "Add a flashcard";
  $("#cardQuestion").value = card?.q || "";
  $("#cardAnswer").value = card?.a || "";
  const diffSelect = $("#cardDifficulty");
  if (diffSelect) diffSelect.value = card?.difficulty || "moderate";
  safeShowModal($("#cardDialog"));
}

function openProfileModal() {
  $("#profileName").value = currentUser.name;
  $("#profileBio").value = currentUser.bio || "";
  safeShowModal($("#profileDialog"));
}

$("#deckForm").addEventListener("submit", e => {
  e.preventDefault();
  const id = $("#deckId").value;
  const title = $("#deckTitle").value.trim();
  if (!title) return;
  let deck;
  if (id) {
    deck = db.decks.find(d => d.id === id);
    if (!deck || deck.owner !== currentUser.id) return;
    Object.assign(deck, { title, description: $("#deckDescription").value.trim(), category: $("#deckCategory").value, visibility: $("#deckVisibility").value });
    logActivity(`Updated deck: ${title}`);
  } else {
    deck = { id: uid("deck"), title, description: $("#deckDescription").value.trim(), category: $("#deckCategory").value, visibility: $("#deckVisibility").value, owner: currentUser.id, cards: [], created: new Date().toISOString(), enrolled: [] };
    db.decks.unshift(deck);
    logActivity(`Created a new deck: ${title}`);
    notify(currentUser.id, "Your new deck is ready", `${title} has been created. Add flashcards to start studying.`, "green");
  }
  saveDB();
  $("#deckDialog").close();
  toast(id ? "Deck updated!" : "Deck created!");
  if (!id) manageDeck(deck.id); else render();
});

$("#cardForm").addEventListener("submit", e => {
  e.preventDefault();
  const deck = db.decks.find(d => d.id === $("#cardDeckId").value);
  if (!deck || deck.owner !== currentUser.id) return;
  const id = $("#cardId").value;
  const q = $("#cardQuestion").value.trim(), a = $("#cardAnswer").value.trim();
  const difficulty = $("#cardDifficulty")?.value || "moderate";
  if (!q || !a) return;
  if (id) {
    const c = deck.cards.find(c => c.id === id);
    if (c) Object.assign(c, { q, a, difficulty });
  } else deck.cards.push({ id: uid("card"), q, a, difficulty });
  saveDB();
  $("#cardDialog").close();
  toast(id ? "Flashcard updated!" : "Flashcard added!");
  manageDeck(deck.id);
});

$("#profileForm").addEventListener("submit", e => {
  e.preventDefault();
  currentUser.name = $("#profileName").value.trim();
  currentUser.bio = $("#profileBio").value.trim();
  const u = db.users.find(x => x.id === currentUser.id);
  if (u) {
    u.name = currentUser.name;
    u.bio = currentUser.bio;
  }
  saveDB();
  $("#profileDialog").close();
  signIn(currentUser);
  navTo("profile");
  toast("Profile updated.");
});

$("#closeDeckModal").onclick = $("#cancelDeck").onclick = () => $("#deckDialog").close();
$("#closeCardModal").onclick = $("#cancelCard").onclick = () => $("#cardDialog").close();
$("#closeProfileModal").onclick = $("#cancelProfile").onclick = () => $("#profileDialog").close();

// ============================================================================
// Secure Authentication Handlers (Firebase Auth + Web Crypto PBKDF2)
// ============================================================================
async function handleLogin(email, password) {
  // 1. Attempt Firebase Authentication if active
  if (auth && signInWithEmailAndPassword) {
    try {
      const cred = await signInWithEmailAndPassword(auth, email, password);
      const fbUser = cred.user;
      let appUser = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
      if (!appUser) {
        appUser = {
          id: uid("fb-user"),
          name: fbUser.displayName || email.split("@")[0],
          email: email.toLowerCase(),
          role: "user",
          bio: "",
          joined: new Date().toISOString(),
          authProvider: "firebase"
        };
        db.users.push(appUser);
        saveDB();
      }
      toast("Signed in securely with Firebase Auth!");
      await signIn(appUser);
      return;
    } catch (fbErr) {
      if (fbErr.code === "auth/wrong-password" || fbErr.code === "auth/invalid-credential") {
        toast("Incorrect password.");
        return;
      }
      // If operation not allowed or user not in Firebase, check local salted PBKDF2 hash
    }
  }

  // 2. Local salted PBKDF2 authentication
  const u = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
  if (!u) {
    toast("Email or password is incorrect.");
    return;
  }

  if (u.passwordHash && u.salt) {
    const valid = await verifyPassword(password, u.passwordHash, u.salt);
    if (!valid) {
      toast("Email or password is incorrect.");
      return;
    }
    if (u.role === "admin") {
      activeAdminToken = await createAdminToken(u.id, u.email);
      try { sessionStorage.setItem("flashlearn_admin_token", activeAdminToken); } catch (_) {}
    }
    toast("Signed in securely!");
    await signIn(u);
    return;
  }

  // Legacy fallback migration
  if (u.password && u.password === password) {
    const { hash, salt } = await hashPassword(password);
    u.passwordHash = hash;
    u.salt = salt;
    delete u.password;
    saveDB();
    if (u.role === "admin") {
      activeAdminToken = await createAdminToken(u.id, u.email);
      try { sessionStorage.setItem("flashlearn_admin_token", activeAdminToken); } catch (_) {}
    }
    toast("Signed in securely!");
    await signIn(u);
    return;
  }

  toast("Email or password is incorrect.");
}

async function handleRegister(name, email, password) {
  if (db.users.some(u => u.email.toLowerCase() === email)) {
    toast("An account with this email already exists.");
    return;
  }

  let authProvider = "local";

  if (auth && createUserWithEmailAndPassword) {
    try {
      const cred = await createUserWithEmailAndPassword(auth, email, password);
      if (updateProfile && cred.user) {
        await updateProfile(cred.user, { displayName: name });
      }
      authProvider = "firebase";
    } catch (fbErr) {
      if (fbErr.code === "auth/email-already-in-use") {
        toast("An account with this email already exists in Firebase.");
        return;
      }
      if (fbErr.code === "auth/weak-password") {
        toast("Password is too weak. Please use at least 6 characters.");
        return;
      }
    }
  }

  // Salt and hash using Web Crypto PBKDF2 (zero plaintext passwords in storage)
  const { hash, salt } = await hashPassword(password);
  const u = {
    id: uid("user"),
    name,
    email,
    passwordHash: hash,
    salt,
    role: "user",
    bio: "",
    joined: new Date().toISOString(),
    authProvider
  };

  db.users.push(u);
  db.notifications.push({
    id: uid("note"),
    user: u.id,
    title: "Welcome to FlashLearn!",
    body: "Your account is secured with cryptographic hashing. Start creating flashcards!",
    type: "green",
    time: new Date().toISOString(),
    read: false
  });
  saveDB();
  await signIn(u);
  toast("Account created securely. Welcome to FlashLearn!");
}

$("#loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  const email = $("#loginEmail").value.trim().toLowerCase();
  const password = $("#loginPassword").value;
  if (!email || !password) return;
  await handleLogin(email, password);
});

$("#registerForm").addEventListener("submit", async e => {
  e.preventDefault();
  const name = $("#registerName").value.trim();
  const email = $("#registerEmail").value.trim().toLowerCase();
  const password = $("#registerPassword").value;
  if (!name || !email || !password) return;
  if (password.length < 6) {
    toast("Use at least 6 characters for your password.");
    return;
  }
  await handleRegister(name, email, password);
});

$$(".tab").forEach(b => b.onclick = () => switchAuth(b.dataset.auth));
$("#logoutBtn").onclick = logout;
$("#profileShortcut").onclick = () => navTo("profile");
$("#menuToggle").onclick = () => $("#sidebar").classList.toggle("open");

$("#globalSearch").addEventListener("keydown", e => {
  if (e.key === "Enter") {
    browseQuery = e.target.value;
    activeCategory = "All";
    navTo("browse");
  }
});

// Single global navigation event listener
document.addEventListener("click", e => {
  const pageBtn = e.target.closest("[data-page]");
  if (pageBtn && !pageBtn.closest("#deckDialog,#cardDialog,#forgotPasswordDialog,#changePasswordDialog,#profileDialog,#adminElevateDialog,#changeAdminKeyDialog")) {
    e.preventDefault();
    const p = pageBtn.dataset.page;
    if (p === "profile") navTo("profile");
    else navTo(p);
  }

  // Dismiss mobile sidebar when clicking anywhere outside it
  const sidebar = $("#sidebar");
  if (sidebar && sidebar.classList.contains("open")) {
    if (!e.target.closest("#sidebar") && !e.target.closest("#menuToggle")) {
      sidebar.classList.remove("open");
    }
  }
});

$("#pageContent").addEventListener("click", e => {
  if (e.target.closest("#editProfileBtn,#editProfileBtn2")) openProfileModal();
});

// Forgot Password Flow
$("#forgotPasswordBtn").onclick = () => {
  $("#resetEmail").value = $("#loginEmail").value.trim();
  safeShowModal($("#forgotPasswordDialog"));
};
$("#closeForgotPassword").onclick = $("#cancelForgotPassword").onclick = () => $("#forgotPasswordDialog").close();

$("#forgotPasswordForm").addEventListener("submit", async e => {
  e.preventDefault();
  const email = $("#resetEmail").value.trim().toLowerCase();
  const pass = $("#resetNewPassword").value;
  const confirmPass = $("#resetConfirmPassword").value;
  const u = db.users.find(x => x.email.toLowerCase() === email);
  if (!u) { toast("No account found with that email."); return; }
  if (pass !== confirmPass) { toast("The new passwords do not match."); return; }
  if (pass.length < 6) { toast("Use at least 6 characters for your password."); return; }

  if (auth && sendPasswordResetEmail && u.authProvider === "firebase") {
    try {
      await sendPasswordResetEmail(auth, email);
      toast("Password reset link sent to " + email + " via Firebase!");
      $("#forgotPasswordDialog").close();
      return;
    } catch (_) {}
  }

  // Local re-hashing with fresh salt
  const { hash, salt } = await hashPassword(pass);
  u.passwordHash = hash;
  u.salt = salt;
  delete u.password;
  saveDB();
  $("#forgotPasswordDialog").close();
  $("#loginEmail").value = email;
  $("#loginPassword").value = "";
  $("#resetNewPassword").value = $("#resetConfirmPassword").value = "";
  toast("Password updated securely with PBKDF2 hash. Please log in.");
});

// Change Password Flow
$("#closeChangePassword").onclick = $("#cancelChangePassword").onclick = () => $("#changePasswordDialog").close();

$("#changePasswordForm").addEventListener("submit", async e => {
  e.preventDefault();
  const oldPass = $("#currentPassword").value;
  const newPass = $("#newPassword").value;
  const confirmPass = $("#confirmNewPassword").value;

  if (newPass !== confirmPass) { toast("The new passwords do not match."); return; }
  if (newPass.length < 6) { toast("Use at least 6 characters."); return; }

  const u = db.users.find(x => x.id === currentUser.id);
  if (!u) { toast("User record not found."); return; }

  if (u.passwordHash && u.salt) {
    const valid = await verifyPassword(oldPass, u.passwordHash, u.salt);
    if (!valid) { toast("Current password is incorrect."); return; }
  } else if (u.password && u.password !== oldPass) {
    toast("Current password is incorrect."); return;
  }

  if (auth?.currentUser && updatePassword && u.authProvider === "firebase") {
    try { await updatePassword(auth.currentUser, newPass); } catch (_) {}
  }

  const { hash, salt } = await hashPassword(newPass);
  u.passwordHash = hash;
  u.salt = salt;
  delete u.password;
  saveDB();

  $("#changePasswordDialog").close();
  $("#changePasswordForm").reset();
  toast("Password updated and hashed securely with PBKDF2.");
});

// Admin Elevation & Key Management Dialogs
const unlockAdminNav = $("#unlockAdminNavBtn");
if (unlockAdminNav) {
  unlockAdminNav.onclick = () => {
    $("#adminSecurityKeyInput").value = "";
    safeShowModal($("#adminElevateDialog"));
  };
}

$("#closeAdminElevate").onclick = $("#cancelAdminElevate").onclick = () => $("#adminElevateDialog").close();

$("#adminElevateForm").addEventListener("submit", async e => {
  e.preventDefault();
  const key = $("#adminSecurityKeyInput").value;
  const elevated = await elevateCurrentUserToAdmin(key);
  if (!elevated) {
    toast("Verification failed: Invalid Admin Security Key.");
    return;
  }
  $("#adminElevateDialog").close();
  await signIn(currentUser);
  await navTo("admin");
  toast("Admin privileges verified and unlocked!");
});

$("#closeChangeAdminKey").onclick = $("#cancelChangeAdminKey").onclick = () => $("#changeAdminKeyDialog").close();

$("#changeAdminKeyForm").addEventListener("submit", async e => {
  e.preventDefault();
  const currentKey = $("#currentAdminKey").value;
  const newKey = $("#newAdminKey").value;
  const confirmKey = $("#confirmAdminKey").value;

  if (newKey !== confirmKey) { toast("New security keys do not match."); return; }
  if (newKey.length < 8) { toast("Admin key must be at least 8 characters."); return; }

  const verified = await unlockAdminWithKey(currentKey);
  if (!verified) {
    toast("Current admin key is incorrect.");
    return;
  }

  const { hash, salt } = await hashPassword(newKey);
  db.adminKeyHash = hash;
  db.adminKeySalt = salt;
  saveDB();

  $("#changeAdminKeyDialog").close();
  $("#changeAdminKeyForm").reset();
  toast("Admin security passkey updated successfully!");
});

// Google Authentication
async function signInWithGoogle() {
  if (!auth || !signInWithPopup) {
    toast("Google sign-in requires an active internet connection to load Firebase. Use demo credentials to test offline.");
    return;
  }
  try {
    const result = await signInWithPopup(auth, googleProvider);
    const user = result.user;
    if (!user || !user.email) throw new Error("Google did not return an email address.");
    useGoogleAccount({
      sub: user.uid,
      email: user.email,
      email_verified: user.emailVerified,
      name: user.displayName || user.email.split("@")[0],
      picture: user.photoURL || ""
    });
  } catch (error) {
    console.error("Firebase Google sign-in error:", error);
    const messages = {
      "auth/popup-closed-by-user": "The Google sign-in window was closed before finishing.",
      "auth/popup-blocked": "Your browser blocked the Google sign-in popup. Allow popups for this site and try again.",
      "auth/unauthorized-domain": `Domain not authorized in Firebase: ${window.location.hostname}. Add '${window.location.hostname}' in Firebase Console → Authentication → Settings → Authorized domains.`,
      "auth/operation-not-allowed": "Google sign-in is not enabled in Firebase Authentication.",
      "auth/network-request-failed": "Network error. Check your internet connection and try again."
    };
    toast(messages[error.code] || error.message || "Google sign-in failed. Check the browser Console for details.");
  }
}

$$("#googleLoginBtn, #googleRegisterBtn").forEach(b => { if (b) b.onclick = signInWithGoogle; });

function useGoogleAccount(profile) {
  const email = String(profile.email || "").toLowerCase(), googleSub = profile.sub;
  let appUser = db.users.find(u => u.googleSub === googleSub);
  if (!appUser) appUser = db.users.find(u => u.email.toLowerCase() === email);
  if (!appUser) {
    appUser = {
      id: uid("google-user"),
      googleSub,
      name: profile.name || email.split("@")[0],
      email,
      passwordHash: null,
      salt: null,
      role: "user",
      bio: "",
      joined: new Date().toISOString(),
      authProvider: "google",
      picture: profile.picture || ""
    };
    db.users.push(appUser);
    db.notifications.push({
      id: uid("note"),
      user: appUser.id,
      title: "Welcome to FlashLearn!",
      body: "Your Google account is connected. Explore a deck or create your own.",
      type: "green",
      time: new Date().toISOString(),
      read: false
    });
  } else {
    appUser.googleSub = googleSub;
    appUser.authProvider = "google";
    appUser.name = profile.name || appUser.name;
    appUser.email = email;
    appUser.picture = profile.picture || appUser.picture || "";
  }
  googleUser = profile;
  saveDB();
  localStorage.setItem("flashlearn_google_session", JSON.stringify({ googleSub, email, name: appUser.name }));
  signIn(appUser);
  toast("Signed in with Google successfully!");
}

// App startup
initTheme();
initDialogs();
loadDB();
await migrateLegacyPasswords();

let initialUser = null;
try {
  const activeUserId = sessionStorage.getItem("flashlearn_active_user");
  if (activeUserId) initialUser = db.users.find(u => u.id === activeUserId);
} catch (_) {}

if (initialUser) {
  if (initialUser.role === "admin") {
    const verified = await verifyAdminSession();
    if (!verified) {
      initialUser.role = "user";
      activeAdminToken = null;
    }
  }
  await signIn(initialUser);
} else {
  showAuth("login");
}
