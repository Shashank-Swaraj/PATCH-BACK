import traverseModule from '@babel/traverse';
import { parseSource } from './parse.js';

const traverse = traverseModule.default ?? traverseModule;

/** How many function calls or variable hops a value is followed through. */
const MAX_DEPTH = 4;
const EQUALITY = new Set(['===', '==', '!==', '!=']);
const SAFE_GLOBALS = new Set(['__dirname', '__filename', 'undefined', 'NaN', 'Infinity']);
const GLOBAL_OBJECTS = new Set(['globalThis', 'window', 'global', 'self']);
/** Functions from these modules return constants when all their arguments are constants. */
const PURE_MODULES = new Set(['path', 'url']);
const KEY_SOURCES = new Set(['keys', 'entries', 'getOwnPropertyNames']);
const ITERATION_METHODS = new Set(['forEach', 'map', 'filter', 'some', 'every', 'reduce', 'flatMap', 'find']);
const MEMBERSHIP_METHODS = new Set(['includes', 'has', 'indexOf']);

const SAFE = Object.freeze({ safe: true, trace: [] });

/**
 * Check one source file against a set of invariants.
 *
 * @param {string} code Source text.
 * @param {{ invariants: object[] }} config A config from parseConfig/normalizeConfig.
 * @param {{ filename?: string }} [options]
 * @returns {{ file: string, findings: object[], errors: object[], sinksChecked: number, durationMs: number }}
 */
export function analyzeSource(code, config, { filename = 'input.js' } = {}) {
  const started = now();
  const result = { file: filename, findings: [], errors: [], sinksChecked: 0, durationMs: 0 };
  const invariants = config?.invariants ?? [];
  const finish = () => {
    result.findings.sort((a, b) => a.line - b.line || a.column - b.column || a.invariantId.localeCompare(b.invariantId));
    result.durationMs = Math.round((now() - started) * 100) / 100;
    return result;
  };

  if (typeof code !== 'string') {
    result.errors.push({ line: 1, column: 1, message: 'Input is not text.' });
    return finish();
  }
  if (invariants.length === 0) return finish();

  let ast;
  try {
    ast = parseSource(code, filename);
  } catch (error) {
    result.errors.push({
      line: error.loc?.line ?? 1,
      column: (error.loc?.column ?? 0) + 1,
      message: `Could not parse this file: ${String(error.message).split('\n')[0].replace(/\s*\(\d+:\d+\)$/, '')}`,
    });
    return finish();
  }

  const ctx = { code, result };
  const calls = invariants.filter((inv) => inv.sink.kind === 'call');
  const assigns = invariants.filter((inv) => inv.sink.kind === 'assign');
  const compares = invariants.filter((inv) => inv.sink.kind === 'compare');

  const onCall = (path) => {
    for (const inv of calls) checkCallSink(path, inv, ctx);
  };
  traverse(ast, {
    CallExpression: onCall,
    OptionalCallExpression: onCall,
    AssignmentExpression(path) {
      for (const inv of assigns) checkAssignSink(path, inv, ctx);
    },
    BinaryExpression(path) {
      for (const inv of compares) checkCompareSink(path, inv, ctx);
    },
  });

  return finish();
}

// ---------------------------------------------------------------------------
// Sinks
// ---------------------------------------------------------------------------

function checkCallSink(path, inv, ctx) {
  for (const pattern of inv.sink.patterns) {
    const match = matchCall(path, pattern);
    if (!match) continue;

    ctx.result.sinksChecked += 1;
    const sinkText = snippet(ctx.code, path.node.callee, 60);
    if (match.viaApply) {
      report(ctx, inv, path.node, sinkText, sinkText, `${sinkText}() is called through .apply(), so its arguments cannot be checked.`, []);
      return;
    }

    const args = path.get('arguments');
    const spreadAt = args.findIndex((arg) => arg.isSpreadElement());
    for (const index of inv.sink.args) {
      const position = index + match.offset;
      if (spreadAt !== -1 && spreadAt <= position) {
        report(ctx, inv, path.node, sinkText, `...${index}`, `${sinkText}() receives spread arguments, so argument ${index + 1} cannot be checked.`, []);
        continue;
      }
      const arg = args[position];
      if (!arg) continue;
      const verdict = evaluate(arg, inv, ctx, { depth: 0, seen: new Set() });
      if (!verdict.safe) {
        const argText = snippet(ctx.code, arg.node, 60);
        report(ctx, inv, path.node, sinkText, argText, `${sinkText}() receives \`${argText}\` without ${describeGuard(inv)}.`, verdict.trace);
      }
    }
    return;
  }
}

function checkAssignSink(path, inv, ctx) {
  if (path.node.operator !== '=') return;
  const left = path.get('left');
  if (!isMember(left) || !left.node.computed) return;
  const prop = left.get('property');
  if (!prop.isIdentifier()) return;

  const source = objectKeySource(prop, ctx.code);
  if (!source) return;
  ctx.result.sinksChecked += 1;
  if (isNullPrototypeObject(left.get('object'))) return;

  const key = prop.node.name;
  if (findGuard(path, key, inv)) return;

  const target = snippet(ctx.code, left.node, 60);
  const expected = inv.guard.keyCheck.length
    ? `checked against ${inv.guard.keyCheck.map((k) => `"${k}"`).join(', ')}`
    : `checked with ${formatNames(inv.guard.check)}`;
  report(ctx, inv, path.node, target, key, `\`${target}\` is written with key \`${key}\` from ${source}, and \`${key}\` is not ${expected} first.`, []);
}

function checkCompareSink(path, inv, ctx) {
  if (!EQUALITY.has(path.node.operator)) return;
  const left = path.get('left');
  const right = path.get('right');
  if (isTrivialOperand(left) || isTrivialOperand(right)) return;

  const hit = [operandName(left), operandName(right)].find((name) => name && inv.sink.regex.test(name));
  if (!hit) return;
  ctx.result.sinksChecked += 1;

  const text = snippet(ctx.code, path.node, 60);
  const fix = inv.guard.use ? ` Use ${inv.guard.use}() instead.` : '';
  report(ctx, inv, path.node, path.node.operator, text, `\`${text}\` compares the secret \`${hit}\` with ${path.node.operator}, which returns faster on the first wrong character.${fix}`, []);
}

// ---------------------------------------------------------------------------
// Is a value safe where it is used?
// ---------------------------------------------------------------------------

/**
 * A value is safe at the point it is used when it is constant, is the result
 * of a sanitizer, is protected by a dominating check, or is built only from
 * safe parts. Parameters are followed into every call site in the file.
 */
function evaluate(input, inv, ctx, state) {
  const p = unwrap(input);

  if (isConstant(p, 0)) return SAFE;
  if (p.isTemplateLiteral()) return allSafe(p.get('expressions'), inv, ctx, state);
  if (p.isBinaryExpression({ operator: '+' })) return allSafe([p.get('left'), p.get('right')], inv, ctx, state);
  if (p.isConditionalExpression()) return allSafe([p.get('consequent'), p.get('alternate')], inv, ctx, state);
  if (p.isLogicalExpression()) return allSafe([p.get('left'), p.get('right')], inv, ctx, state);
  if (p.isSequenceExpression()) return evaluate(p.get('expressions').at(-1), inv, ctx, state);
  if (isCall(p) && inv.guard.sanitize.includes(calleeName(p))) return SAFE;

  const key = accessKey(p.node);
  if (key && inv.guard.check.length > 0 && findGuard(p, key, inv)) return SAFE;

  if (p.isIdentifier()) return evaluateIdentifier(p, inv, ctx, state);

  const text = snippet(ctx.code, p.node, 60);
  if (isMember(p)) return unsafe(`\`${text}\` is not checked before it is used`);
  return unsafe(`\`${text}\` is not checked or sanitized`);
}

function allSafe(paths, inv, ctx, state) {
  for (const part of paths) {
    const verdict = evaluate(part, inv, ctx, state);
    if (!verdict.safe) return verdict;
  }
  return SAFE;
}

function evaluateIdentifier(p, inv, ctx, state) {
  const name = p.node.name;
  const binding = p.scope.getBinding(name);
  if (!binding) return SAFE_GLOBALS.has(name) ? SAFE : unsafe(`\`${name}\` is a global value that is not checked`);
  if (binding.kind === 'param') return evaluateParam(binding, p, inv, ctx, state);
  if (binding.kind === 'module') return unsafe(`\`${name}\` is imported from another module and is not checked here`);

  if (binding.path.isVariableDeclarator() && binding.path.get('id').isIdentifier()) {
    if (binding.constantViolations.length > 0) {
      return unsafe(`\`${name}\` is reassigned, so its value on line ${lineOf(p)} cannot be verified`);
    }
    const init = binding.path.get('init');
    const loop = binding.path.parentPath.parentPath;
    if (binding.path.parentPath.key === 'left' && (loop.isForOfStatement() || loop.isForInStatement())) {
      return unsafe(`\`${name}\` is a loop variable over \`${snippet(ctx.code, loop.node.right, 60)}\`, which is not checked`);
    }
    if (!init.node) return unsafe(`\`${name}\` is declared without a value`);
    if (state.depth >= MAX_DEPTH) return unsafe(`\`${name}\` is derived through too many steps to verify`);
    const verdict = evaluate(init, inv, ctx, { ...state, depth: state.depth + 1 });
    if (verdict.safe) return SAFE;
    return {
      safe: false,
      trace: [`\`${name}\` is set on line ${lineOf(binding.path)} from \`${snippet(ctx.code, init.node, 60)}\``, ...verdict.trace],
    };
  }
  return unsafe(`\`${name}\` is not checked before it is used`);
}

function evaluateParam(binding, p, inv, ctx, state) {
  const name = p.node.name;
  const fnPath = binding.scope.path;
  if (!fnPath.isFunction()) return unsafe(`\`${name}\` is not checked before it is used`);

  const index = fnPath.node.params.findIndex(
    (param) => param === binding.identifier || (param.type === 'AssignmentPattern' && param.left === binding.identifier),
  );
  if (index === -1) return unsafe(`\`${name}\` comes from a destructured parameter and is not checked`);
  if (binding.constantViolations.length > 0) {
    return unsafe(`\`${name}\` is reassigned inside the function, so its value cannot be verified`);
  }

  const fn = functionIdentity(fnPath);
  if (!fn) {
    return unsafe(
      `\`${name}\` is a parameter of a callback or method whose callers cannot be found by name, so it is treated as untrusted`,
    );
  }
  if (state.seen.has(fnPath.node)) return SAFE; // recursive call: the outer call sites decide
  const head = `\`${name}\` is parameter ${index + 1} of \`${fn.name}()\``;
  if (fn.exported) return unsafeTrace([head, `\`${fn.name}()\` is exported, so callers in other files cannot be checked`]);
  if (state.depth >= MAX_DEPTH) return unsafeTrace([head, `the call chain into \`${fn.name}()\` is too deep to verify`]);

  const callSites = [];
  for (const ref of fn.binding.referencePaths) {
    const parent = ref.parentPath;
    if (isCall(parent) && parent.node.callee === ref.node) {
      callSites.push(parent);
    } else {
      return unsafeTrace([head, `\`${fn.name}\` is also used as a value on line ${lineOf(ref)}, so not every caller can be checked`]);
    }
  }
  const external = callSites.filter((call) => !call.findParent((ancestor) => ancestor.node === fnPath.node));
  if (external.length === 0) {
    return unsafeTrace([head, `\`${fn.name}()\` is never called in this file, so its callers cannot be checked`]);
  }

  const seen = new Set(state.seen).add(fnPath.node);
  for (const call of external) {
    const args = call.get('arguments');
    const spreadAt = args.findIndex((arg) => arg.isSpreadElement());
    if (spreadAt !== -1 && spreadAt <= index) {
      return unsafeTrace([head, `\`${fn.name}()\` is called with spread arguments on line ${lineOf(call)}`]);
    }
    const arg = args[index];
    if (!arg) continue; // the parameter is undefined at this call
    const verdict = evaluate(arg, inv, ctx, { depth: state.depth + 1, seen });
    if (!verdict.safe) {
      return unsafeTrace([
        head,
        `\`${fn.name}()\` is called on line ${lineOf(call)} with \`${snippet(ctx.code, arg.node, 60)}\``,
        ...verdict.trace,
      ]);
    }
  }
  return SAFE;
}

/** Name and binding of a function, when its callers can be found by name in this file. */
function functionIdentity(fnPath) {
  let name;
  let binding;
  let exported;
  if (fnPath.isFunctionDeclaration() && fnPath.node.id) {
    name = fnPath.node.id.name;
    binding = fnPath.parentPath.scope.getBinding(name);
    exported = fnPath.parentPath.isExportNamedDeclaration() || fnPath.parentPath.isExportDefaultDeclaration();
  } else if (
    (fnPath.isArrowFunctionExpression() || fnPath.isFunctionExpression()) &&
    fnPath.parentPath.isVariableDeclarator() &&
    fnPath.key === 'init' &&
    fnPath.parentPath.get('id').isIdentifier()
  ) {
    name = fnPath.parentPath.node.id.name;
    binding = fnPath.parentPath.scope.getBinding(name);
    exported = Boolean(fnPath.parentPath.parentPath?.parentPath?.isExportNamedDeclaration());
  } else {
    return null;
  }
  if (!binding || binding.constantViolations.length > 0) return null;
  return { name, binding, exported };
}

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------

/**
 * Find a check on `key` that every path to `start` must pass, within the
 * same function. Two shapes count:
 *   - `start` sits inside a branch of an if, ternary or && / || whose test
 *     contains the check;
 *   - an earlier statement in an enclosing block is `if (<check>) <exit>`
 *     (return, throw, continue or break), or an assertion call such as
 *     `assertInsideRoot(p)` named in guard.check.
 * The value must not be reassigned between the check and `start`.
 * Limitation: which way the check points is not verified.
 */
function findGuard(start, key, inv) {
  let child = start;
  let parent = start.parentPath;
  while (parent && !parent.isFunction()) {
    if ((parent.isIfStatement() || parent.isConditionalExpression()) && child.key !== 'test') {
      if (testGuards(parent.get('test'), key, inv, 0)) return parent;
    } else if (parent.isLogicalExpression() && child.key === 'right') {
      if (testGuards(parent.get('left'), key, inv, 0)) return parent;
    }

    if (
      typeof child.key === 'number' &&
      (parent.isBlockStatement() || parent.isProgram() || parent.isSwitchCase() || parent.isStaticBlock())
    ) {
      const siblings = parent.get(child.listKey);
      for (let i = child.key - 1; i >= 0; i -= 1) {
        const statement = siblings[i];
        if (statementGuards(statement, key, inv) && !reassignedBetween(statement, start, key)) return statement;
      }
    }
    child = parent;
    parent = parent.parentPath;
  }
  return null;
}

function statementGuards(statement, key, inv) {
  if (statement.isIfStatement()) {
    if (!testGuards(statement.get('test'), key, inv, 0)) return false;
    return exits(statement.get('consequent')) || (Boolean(statement.node.alternate) && exits(statement.get('alternate')));
  }
  if (statement.isExpressionStatement()) {
    let expression = statement.get('expression');
    if (expression.isAwaitExpression()) expression = expression.get('argument');
    return (
      isCall(expression) &&
      inv.guard.check.includes(calleeName(expression)) &&
      expression.get('arguments').some((arg) => refersTo(arg, key, 0))
    );
  }
  return false;
}

/** Does this statement always leave the current block? */
function exits(statement) {
  if (
    statement.isReturnStatement() ||
    statement.isThrowStatement() ||
    statement.isContinueStatement() ||
    statement.isBreakStatement()
  ) {
    return true;
  }
  if (statement.isBlockStatement()) return statement.get('body').some((inner) => exits(inner));
  if (statement.isIfStatement()) {
    return Boolean(statement.node.alternate) && exits(statement.get('consequent')) && exits(statement.get('alternate'));
  }
  if (statement.isExpressionStatement()) {
    const expression = statement.get('expression');
    return isCall(expression) && accessKey(expression.node.callee) === 'process.exit';
  }
  return false;
}

/** Does a condition contain a check on `key`? */
function testGuards(test, key, inv, depth) {
  for (const p of subtree(test)) {
    if (isCall(p)) {
      const callee = p.get('callee');
      const name = calleeName(p);
      if (inv.guard.check.includes(name)) {
        if (isMember(callee) && refersTo(callee.get('object'), key, 0)) return true;
        if (p.get('arguments').some((arg) => refersTo(arg, key, 0))) return true;
      }
      if (
        inv.guard.keyCheck.length > 0 &&
        MEMBERSHIP_METHODS.has(name) &&
        isMember(callee) &&
        p.get('arguments').some((arg) => refersTo(arg, key, 0)) &&
        holdsBlockedKey(callee.get('object'), inv, 0)
      ) {
        return true;
      }
    }
    if (inv.guard.keyCheck.length > 0 && p.isBinaryExpression() && EQUALITY.has(p.node.operator)) {
      const left = p.get('left');
      const right = p.get('right');
      if ((refersTo(left, key, 0) && isBlockedKey(right, inv)) || (refersTo(right, key, 0) && isBlockedKey(left, inv))) {
        return true;
      }
    }
    // `const inside = p.startsWith(root); if (!inside) return;`
    if (depth < 3 && p.isIdentifier() && p.isReferencedIdentifier()) {
      const binding = p.scope.getBinding(p.node.name);
      if (binding?.constant && binding.path.isVariableDeclarator() && binding.path.node.init) {
        if (testGuards(binding.path.get('init'), key, inv, depth + 1)) return true;
      }
    }
  }
  return false;
}

/** Does an expression use `key`, directly or through a variable derived from it? */
function refersTo(path, key, depth) {
  for (const p of subtree(path)) {
    const isRef = p.isIdentifier() && p.isReferencedIdentifier();
    if ((isRef || isMember(p)) && accessKey(p.node) === key) return true;
    if (isRef && depth < 3 && p.node.name !== key) {
      const binding = p.scope.getBinding(p.node.name);
      if (
        binding?.path.isVariableDeclarator() &&
        binding.path.get('id').isIdentifier() &&
        binding.path.node.init &&
        refersTo(binding.path.get('init'), key, depth + 1)
      ) {
        return true;
      }
    }
  }
  return false;
}

function reassignedBetween(guard, use, key) {
  const binding = use.scope.getBinding(key.split('.')[0]);
  if (!binding) return false;
  return binding.constantViolations.some(
    (violation) => violation.node.start > guard.node.end && violation.node.start < use.node.start,
  );
}

function isBlockedKey(path, inv) {
  const p = unwrap(path);
  if (p.isStringLiteral()) return inv.guard.keyCheck.includes(p.node.value);
  if (p.isTemplateLiteral() && p.node.expressions.length === 0) {
    return inv.guard.keyCheck.includes(p.node.quasis[0].value.cooked);
  }
  return false;
}

function holdsBlockedKey(path, inv, depth) {
  const p = unwrap(path);
  if (p.isArrayExpression()) return p.get('elements').some((el) => el.node && isBlockedKey(el, inv));
  if (p.isNewExpression() && p.get('callee').isIdentifier({ name: 'Set' }) && p.node.arguments.length > 0) {
    return holdsBlockedKey(p.get('arguments')[0], inv, depth + 1);
  }
  if (p.isIdentifier() && depth < 3) {
    const binding = p.scope.getBinding(p.node.name);
    if (binding?.constant && binding.path.isVariableDeclarator() && binding.path.node.init) {
      return holdsBlockedKey(binding.path.get('init'), inv, depth + 1);
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Matching calls against sink patterns
// ---------------------------------------------------------------------------

function matchCall(path, pattern) {
  const callee = unwrap(path.get('callee'));
  if (isMember(callee)) {
    const prop = propName(callee);
    if ((prop === 'call' || prop === 'apply') && calleeMatches(callee.get('object'), pattern, 0)) {
      return prop === 'call' ? { offset: 1 } : { viaApply: true };
    }
  }
  return calleeMatches(callee, pattern, 0) ? { offset: 0 } : null;
}

function calleeMatches(input, pattern, depth) {
  const c = unwrap(input);
  if (isMember(c)) {
    if (propName(c) !== pattern.name) return false;
    if (pattern.kind === 'method') return true;
    const object = unwrap(c.get('object'));
    if (pattern.kind === 'global') {
      return object.isIdentifier() && GLOBAL_OBJECTS.has(object.node.name) && !object.scope.getBinding(object.node.name);
    }
    const mod = moduleOf(object);
    if (mod !== null) return sameModule(mod, pattern.object);
    return accessKey(object.node) === pattern.object;
  }

  if (c.isIdentifier()) {
    const binding = c.scope.getBinding(c.node.name);
    if (!binding) return pattern.kind === 'global' && c.node.name === pattern.name;
    const imported = importedName(binding);
    if (imported) {
      return pattern.kind === 'qualified' && imported.name === pattern.name && sameModule(imported.module, pattern.object);
    }
    // const send = res.sendFile.bind(res);  const run = cp.exec;
    if (depth < 3 && binding.constant && binding.path.isVariableDeclarator() && binding.path.get('id').isIdentifier()) {
      let target = binding.path.node.init ? unwrap(binding.path.get('init')) : null;
      if (target && isCall(target) && isMember(target.get('callee')) && propName(target.get('callee')) === 'bind') {
        target = unwrap(target.get('callee').get('object'));
      }
      if (target && (isMember(target) || target.isIdentifier())) return calleeMatches(target, pattern, depth + 1);
    }
  }
  return false;
}

/** Module name when `path` is a whole module object (require result, namespace or default import). */
function moduleOf(path) {
  if (isRequireCall(path.node)) return path.node.arguments[0].value;
  if (!path.isIdentifier()) return null;
  const binding = path.scope.getBinding(path.node.name);
  if (!binding) return null;
  if (binding.path.isImportNamespaceSpecifier() || binding.path.isImportDefaultSpecifier()) {
    return binding.path.parentPath.node.source.value;
  }
  if (binding.path.isVariableDeclarator() && binding.path.get('id').isIdentifier() && isRequireCall(binding.path.node.init)) {
    return binding.path.node.init.arguments[0].value;
  }
  return null;
}

/** Module and export name when a binding is one named export of a module. */
function importedName(binding) {
  const bp = binding.path;
  if (bp.isImportSpecifier()) {
    const imported = bp.node.imported;
    return { module: bp.parentPath.node.source.value, name: imported.name ?? imported.value };
  }
  if (!bp.isVariableDeclarator()) return null;
  const { id, init } = bp.node;
  if (id.type === 'ObjectPattern' && isRequireCall(init)) {
    for (const property of id.properties) {
      if (property.type !== 'ObjectProperty') continue;
      const value = property.value.type === 'AssignmentPattern' ? property.value.left : property.value;
      if (value === binding.identifier) {
        const name = property.key.type === 'Identifier' ? property.key.name : property.key.value;
        return { module: init.arguments[0].value, name };
      }
    }
  }
  if (id.type === 'Identifier' && init?.type === 'MemberExpression' && isRequireCall(init.object)) {
    const name = init.computed ? init.property.value : init.property.name;
    if (typeof name === 'string') return { module: init.object.arguments[0].value, name };
  }
  return null;
}

function isRequireCall(node) {
  return (
    node?.type === 'CallExpression' &&
    node.callee.type === 'Identifier' &&
    node.callee.name === 'require' &&
    node.arguments.length === 1 &&
    node.arguments[0].type === 'StringLiteral'
  );
}

function sameModule(a, b) {
  return a.replace(/^node:/, '') === b.replace(/^node:/, '');
}

// ---------------------------------------------------------------------------
// Prototype-pollution helpers
// ---------------------------------------------------------------------------

/** Where a key variable comes from, when it iterates over an object's own keys. */
function objectKeySource(propPath, code) {
  const binding = propPath.scope.getBinding(propPath.node.name);
  if (!binding) return null;
  const id = binding.identifier;

  if (binding.path.isVariableDeclarator()) {
    const declaration = binding.path.parentPath;
    const loop = declaration.parentPath;
    if (declaration.key !== 'left') return null;
    const pattern = binding.path.node.id;
    if (loop.isForInStatement() && pattern === id) return 'a for...in loop';
    if (loop.isForOfStatement() && isKeysCall(loop.get('right'))) {
      if (pattern === id || (pattern.type === 'ArrayPattern' && pattern.elements[0] === id)) {
        return snippet(code, loop.node.right);
      }
    }
    return null;
  }

  if (binding.kind === 'param') {
    const fn = binding.scope.path;
    const call = fn.parentPath;
    if (!fn.isFunction() || !isCall(call) || fn.listKey !== 'arguments' || fn.key !== 0) return null;
    const callee = call.get('callee');
    if (!isMember(callee) || !ITERATION_METHODS.has(propName(callee)) || !isKeysCall(callee.get('object'))) return null;
    const first = fn.node.params[0];
    if (first === id || (first?.type === 'ArrayPattern' && first.elements[0] === id)) return snippet(code, callee.node.object);
  }
  return null;
}

function isKeysCall(path) {
  const p = unwrap(path);
  if (!isCall(p)) return false;
  const key = accessKey(p.node.callee);
  if (key === 'Reflect.ownKeys') return true;
  return Boolean(key?.startsWith('Object.')) && KEY_SOURCES.has(key.slice(7)) && !p.scope.getBinding('Object');
}

function isNullPrototypeObject(path) {
  const p = unwrap(path);
  if (!p.isIdentifier()) return false;
  const binding = p.scope.getBinding(p.node.name);
  const init = binding?.path.isVariableDeclarator() ? binding.path.node.init : null;
  return Boolean(
    init?.type === 'CallExpression' &&
      accessKey(init.callee) === 'Object.create' &&
      init.arguments[0]?.type === 'NullLiteral',
  );
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function isConstant(input, depth) {
  const p = unwrap(input);
  if (p.isStringLiteral() || p.isNumericLiteral() || p.isBooleanLiteral() || p.isNullLiteral() || p.isBigIntLiteral()) {
    return true;
  }
  if (p.isTemplateLiteral()) return p.get('expressions').every((e) => isConstant(e, depth));
  if (p.isBinaryExpression({ operator: '+' })) return isConstant(p.get('left'), depth) && isConstant(p.get('right'), depth);
  if (p.isMetaProperty()) return true;
  if (isMember(p) && unwrap(p.get('object')).isMetaProperty()) return true; // import.meta.url
  if (p.isIdentifier()) {
    const binding = p.scope.getBinding(p.node.name);
    if (!binding) return SAFE_GLOBALS.has(p.node.name);
    if (
      depth < MAX_DEPTH &&
      binding.constant &&
      binding.path.isVariableDeclarator() &&
      binding.path.get('id').isIdentifier() &&
      binding.path.node.init
    ) {
      return isConstant(binding.path.get('init'), depth + 1);
    }
    return false;
  }
  if (isCall(p)) {
    const callee = unwrap(p.get('callee'));
    if (accessKey(callee.node) === 'process.cwd' && !p.scope.getBinding('process')) return true;
    if (isPureModuleCall(callee)) return p.get('arguments').every((arg) => !arg.isSpreadElement() && isConstant(arg, depth + 1));
  }
  return false;
}

function isPureModuleCall(callee) {
  if (isMember(callee)) {
    const mod = moduleOf(unwrap(callee.get('object')));
    return mod !== null && PURE_MODULES.has(mod.replace(/^node:/, ''));
  }
  if (callee.isIdentifier()) {
    const binding = callee.scope.getBinding(callee.node.name);
    const imported = binding && importedName(binding);
    return Boolean(imported && PURE_MODULES.has(imported.module.replace(/^node:/, '')));
  }
  return false;
}

function isTrivialOperand(input) {
  const p = unwrap(input);
  if (p.isStringLiteral() || p.isNumericLiteral() || p.isBooleanLiteral() || p.isNullLiteral() || p.isBigIntLiteral()) {
    return true;
  }
  if (p.isTemplateLiteral() && p.node.expressions.length === 0) return true;
  if (p.isIdentifier({ name: 'undefined' }) && !p.scope.getBinding('undefined')) return true;
  if (p.isUnaryExpression() && (p.node.operator === 'typeof' || p.node.operator === 'void')) return true;
  if (isMember(p) && ['length', 'size'].includes(propName(p))) return true;
  return false;
}

function operandName(input) {
  const p = unwrap(input);
  if (p.isIdentifier()) return p.node.name;
  if (isMember(p)) return propName(p);
  if (isCall(p)) return calleeName(p);
  return null;
}

function unwrap(path) {
  let p = path;
  while (
    p.isParenthesizedExpression() ||
    p.isTSAsExpression() ||
    p.isTSSatisfiesExpression() ||
    p.isTSNonNullExpression() ||
    p.isTSTypeAssertion() ||
    p.isTypeCastExpression() ||
    p.isAwaitExpression()
  ) {
    p = p.get(p.isAwaitExpression() ? 'argument' : 'expression');
  }
  return p;
}

function isMember(path) {
  return path.isMemberExpression() || path.isOptionalMemberExpression();
}

function isCall(path) {
  return path.isCallExpression() || path.isOptionalCallExpression();
}

function propName(memberPath) {
  const node = memberPath.node;
  if (!node.computed) return node.property.type === 'Identifier' ? node.property.name : null;
  const evaluated = memberPath.get('property').evaluate();
  return evaluated.confident && typeof evaluated.value === 'string' ? evaluated.value : null;
}

function calleeName(callPath) {
  const callee = unwrap(callPath.get('callee'));
  if (callee.isIdentifier()) return callee.node.name;
  if (isMember(callee)) return propName(callee);
  return null;
}

/** Stable text for an identifier or a chain of plain property reads, such as `req.query.file`. */
function accessKey(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const object = accessKey(node.object);
    if (object === null) return null;
    if (!node.computed && node.property.type === 'Identifier') return `${object}.${node.property.name}`;
    if (node.computed && node.property.type === 'StringLiteral') return `${object}.${node.property.value}`;
  }
  return null;
}

function subtree(path) {
  const paths = [path];
  path.traverse({
    enter(p) {
      paths.push(p);
    },
  });
  return paths;
}

function describeGuard(inv) {
  const parts = [];
  if (inv.guard.check.length) parts.push(`a ${formatNames(inv.guard.check)} check that stops execution when it fails`);
  if (inv.guard.sanitize.length) parts.push(`passing through ${formatNames(inv.guard.sanitize)}`);
  return parts.join(' or ');
}

function formatNames(names) {
  return names.map((n) => `\`${n}\``).join(' / ');
}

function unsafe(reason) {
  return { safe: false, trace: [reason] };
}

function unsafeTrace(trace) {
  return { safe: false, trace };
}

function lineOf(path) {
  return path.node.loc?.start.line ?? 0;
}

function snippet(code, node, max = 80) {
  const text = code.slice(node.start, node.end).replace(/\s+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function report(ctx, inv, node, sinkText, valueText, message, trace) {
  const loc = node.loc;
  ctx.result.findings.push({
    invariantId: inv.id,
    title: inv.title,
    cwe: inv.cwe,
    severity: inv.severity,
    origin: inv.origin,
    line: loc.start.line,
    column: loc.start.column + 1,
    endLine: loc.end.line,
    endColumn: loc.end.column + 1,
    sink: sinkText,
    message: inv.message ? `${inv.message} ${message}` : message,
    trace,
    fingerprint: `${inv.id}|${sinkText}|${valueText}`.replace(/\s+/g, ' '),
  });
}

function now() {
  return globalThis.performance?.now?.() ?? Date.now();
}
