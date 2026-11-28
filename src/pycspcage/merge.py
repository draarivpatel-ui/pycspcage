"""Safe CSP merge helpers."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .builder import build_csp, normalize_directive_input
from .constants import CSP_DIRECTIVE_ORDER, CSP_PARSE_HARD_LIMITS, CSPCAGE_ERROR_CODES, FETCH_DIRECTIVES, SOURCE_LIST_DIRECTIVES
from .errors import CspCageError
from .model import ParsedCsp
from .parser import parse_csp, parse_source_expression
from .utils import base64_value_has_mixed_alphabets, truncate_detail, unique_tokens

_OPTION_KEYS = {"allow_unsafe_inline", "allowUnsafeInline", "allow_none_widening", "allowNoneWidening", "require_clean_audit", "requireCleanAudit"}

_FETCH_FALLBACKS = {
    "script-src-elem": ("script-src",),
    "script-src-attr": ("script-src",),
    "style-src-elem": ("style-src",),
    "style-src-attr": ("style-src",),
    "frame-src": ("child-src",),
    "worker-src": ("child-src", "script-src"),
}

_RESTRICTIVE_NON_SOURCE_DIRECTIVES = frozenset(("sandbox", "trusted-types"))

_STRICT_DYNAMIC_MERGE_DIRECTIVES = frozenset(("default-src", "script-src", "script-src-elem", "script-src-attr"))

_STRICT_DYNAMIC_FALLBACK_SOURCES = frozenset(("default-src", "script-src"))

_WEBKIT_STRICT_DYNAMIC_INLINE_DIRECTIVES = frozenset(("default-src", "script-src", "script-src-elem"))

_CSP3_STRICT_DYNAMIC_INLINE_DIRECTIVES = frozenset(("default-src", "script-src", "script-src-elem", "script-src-attr"))

_WEBKIT_BROADER_WILDCARD_DIRECTIVES = frozenset(("img-src", "media-src"))


def _map_from_parsed(parsed: ParsedCsp) -> Dict[str, List[str]]:
    if parsed.policy_count != 1:
        raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "merge inputs must each contain exactly one policy")
    if parsed.errors:
        raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "parsed merge input contains non-strict parse errors")
    output: Dict[str, List[str]] = {}
    for item in parsed.policies[0].directives:
        if not item.ignored:
            if item.name in SOURCE_LIST_DIRECTIVES and len(item.tokens) == 0:
                raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "parsed merge input contains an empty source list for " + item.name)
            output[item.name] = list(item.tokens)
    return output


def _validate_mapping_sources(mapping: Mapping[str, Sequence[str]]) -> None:
    for name, tokens in mapping.items():
        if name not in SOURCE_LIST_DIRECTIVES:
            continue
        for index, token in enumerate(tokens):
            try:
                parse_source_expression(token, int(CSP_PARSE_HARD_LIMITS["max_source_length"]))
            except CspCageError as error:
                raise CspCageError(
                    CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"],
                    "directive mapping contains an invalid source expression for " + name + " at token index " + str(index),
                ) from error


def _map_from_input(input_value: object) -> Dict[str, List[str]]:
    if isinstance(input_value, str):
        return _map_from_parsed(parse_csp(input_value))
    if isinstance(input_value, ParsedCsp):
        return _map_from_parsed(input_value)
    if isinstance(input_value, dict):
        return normalize_directive_input(input_value)
    raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "merge input must be a CSP string, parsed CSP, or directive mapping")


def _normalize_merge_options(options: Optional[Mapping[str, Any]]) -> Mapping[str, bool]:
    if options is None:
        return {"allow_unsafe_inline": False, "allow_none_widening": False, "require_clean_audit": False}
    if not isinstance(options, dict):
        raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_OPTIONS"], "merge options must be a mapping")
    for key in options:
        if key not in _OPTION_KEYS:
            raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_OPTIONS"], "unknown merge option " + truncate_detail(key, 40))
    return {
        "allow_unsafe_inline": options.get("allow_unsafe_inline", options.get("allowUnsafeInline", False)) is True,
        "allow_none_widening": options.get("allow_none_widening", options.get("allowNoneWidening", False)) is True,
        "require_clean_audit": options.get("require_clean_audit", options.get("requireCleanAudit", False)) is True,
    }


def _ordered_names(names: Iterable[str]) -> List[str]:
    present = set(names)
    known = [name for name in CSP_DIRECTIVE_ORDER if name in present]
    unknown = sorted(name for name in present if name not in CSP_DIRECTIVE_ORDER)
    return known + unknown


def _none_token(token: str) -> bool:
    return token.lower() == "'none'"


def _unsafe_inline_token(token: str) -> bool:
    return token.lower() == "'unsafe-inline'"


def _strict_dynamic_token(token: str) -> bool:
    return token.lower() == "'strict-dynamic'"


def _self_token(token: str) -> bool:
    return token.lower() == "'self'"


def _first_strict_dynamic_index(tokens: Sequence[str]) -> Optional[int]:
    for index, token in enumerate(tokens):
        if _strict_dynamic_token(token):
            return index
    return None


def _webkit_order_sensitive_token(token: str) -> bool:
    return token != "*" and not token.startswith("'")


def _strict_dynamic_intersection_order(result: List[str], template: Sequence[str], token_sets: Sequence[Sequence[str]]) -> List[str]:
    result_tokens = set(result)
    must_follow = set()
    for tokens in token_sets:
        strict_index = _first_strict_dynamic_index(tokens)
        if strict_index is None:
            continue
        for index, token in enumerate(tokens):
            if index > strict_index and token in result_tokens and _webkit_order_sensitive_token(token):
                must_follow.add(token)
    output: List[str] = []
    emitted = set()
    inserted = False
    for token in template:
        if _strict_dynamic_token(token):
            if not inserted:
                output.append("'strict-dynamic'")
                inserted = True
            continue
        if token not in result_tokens or token in emitted:
            continue
        if token in must_follow and not inserted:
            output.append("'strict-dynamic'")
            inserted = True
        output.append(token)
        emitted.add(token)
    if not inserted:
        insertion_index = len(output)
        for index, token in enumerate(output):
            if token in must_follow:
                insertion_index = index
                break
        output.insert(insertion_index, "'strict-dynamic'")
    for token in result:
        if token not in emitted:
            output.append(token)
    return output


def _without_strict_dynamic(tokens: Sequence[str]) -> List[str]:
    return [token for token in tokens if not _strict_dynamic_token(token)]


def _webkit_fallback_tokens(tokens: Sequence[str]) -> List[str]:
    strict_index = _first_strict_dynamic_index(tokens)
    if strict_index is None:
        return list(tokens)
    output: List[str] = []
    for index, token in enumerate(tokens):
        if _strict_dynamic_token(token):
            continue
        if _self_token(token):
            continue
        if _unsafe_inline_token(token):
            continue
        if index > strict_index and _webkit_order_sensitive_token(token):
            continue
        output.append(token)
    return output


def _apply_none_widening(tokens: Sequence[str], original_tokens: Sequence[str], allow_none_widening: bool) -> List[str]:
    if not allow_none_widening or len(original_tokens) == 1 or not any(_none_token(token) for token in original_tokens):
        return list(tokens)
    return [token for token in tokens if not _none_token(token)]


def _entry_for_target(entry: Tuple[Sequence[str], str], name: str, allow_none_widening: bool = False) -> Tuple[List[str], str]:
    tokens, source = entry
    if source in _STRICT_DYNAMIC_FALLBACK_SOURCES and name not in _WEBKIT_STRICT_DYNAMIC_INLINE_DIRECTIVES:
        return _apply_none_widening(_webkit_fallback_tokens(tokens), tokens, allow_none_widening), source
    return list(tokens), source


def _undiscarded_strict_dynamic_tokens(tokens: Sequence[str], name: str) -> List[str]:
    output = _without_strict_dynamic(tokens)
    if name in _CSP3_STRICT_DYNAMIC_INLINE_DIRECTIVES and any(_strict_dynamic_token(token) for token in tokens):
        output = [token for token in output if not _unsafe_inline_token(token)]
    return output


def _undiscarded_entry_for_target(entry: Tuple[Sequence[str], str], name: str, allow_none_widening: bool = False) -> Tuple[List[str], str]:
    tokens, source = entry
    if source in _STRICT_DYNAMIC_FALLBACK_SOURCES and name not in _WEBKIT_STRICT_DYNAMIC_INLINE_DIRECTIVES:
        return _apply_none_widening(_undiscarded_strict_dynamic_tokens(tokens, name), tokens, allow_none_widening), source
    return list(tokens), source


def _comparison_source_tokens(tokens: Sequence[str]) -> List[str]:
    if len(tokens) == 0:
        return ["'none'"]
    return list(tokens)


def _worker_entry_uses_strict_script(entry: Tuple[Sequence[str], str]) -> bool:
    tokens, source = entry
    return source == "script-src" and any(_strict_dynamic_token(token) for token in tokens)


def _assert_unsafe_inline_allowed(tokens: Sequence[str], options: Mapping[str, bool]) -> None:
    if not options["allow_unsafe_inline"] and any(_unsafe_inline_token(token) for token in tokens):
        raise CspCageError(CSPCAGE_ERROR_CODES["UNSAFE_INLINE_MERGE"], "merged output would contain 'unsafe-inline'; pass allow_unsafe_inline only after explicit review")


def _single_alphabet_hash_token(token: str) -> bool:
    if len(token) < 2 or not token.startswith("'") or not token.endswith("'"):
        return False
    _algorithm, separator, digest = token[1:-1].partition("-")
    if not separator or len(digest) == 0:
        return False
    return not base64_value_has_mixed_alphabets(digest)


def _nonce_or_hash_token(token: str, require_cross_browser: bool) -> bool:
    try:
        source = parse_source_expression(token, int(CSP_PARSE_HARD_LIMITS["max_source_length"]))
    except CspCageError:
        return False
    if source.kind == "nonce":
        return True
    if source.kind != "hash":
        return False
    if not require_cross_browser:
        return True
    return _single_alphabet_hash_token(token)


def _unsafe_inline_suppressed(tokens: Sequence[str], directive_name: str, require_cross_browser: bool) -> bool:
    if not any(_unsafe_inline_token(token) for token in tokens):
        return False
    if any(_nonce_or_hash_token(token, require_cross_browser) for token in tokens):
        return True
    return directive_name in _WEBKIT_STRICT_DYNAMIC_INLINE_DIRECTIVES and any(_strict_dynamic_token(token) for token in tokens)


def _effective_source_entry(mapping: Mapping[str, Sequence[str]], name: str) -> Optional[Tuple[Sequence[str], str]]:
    if name in mapping:
        return mapping[name], name
    if name not in FETCH_DIRECTIVES:
        return None
    for fallback in _FETCH_FALLBACKS.get(name, ()):
        if fallback in mapping:
            return mapping[fallback], fallback
    if "default-src" in mapping:
        return mapping["default-src"], "default-src"
    return None


def _effective_target_entry(mapping: Mapping[str, Sequence[str]], name: str, allow_none_widening: bool = False) -> Optional[Tuple[List[str], str]]:
    entry = _effective_source_entry(mapping, name)
    if entry is None:
        return None
    return _entry_for_target(entry, name, allow_none_widening)


def _effective_source_tokens(mapping: Mapping[str, Sequence[str]], name: str, allow_none_widening: bool = False) -> Optional[Sequence[str]]:
    entry = _effective_target_entry(mapping, name, allow_none_widening)
    return entry[0] if entry is not None else None


def _effective_token_sets(maps: Sequence[Mapping[str, Sequence[str]]], name: str, allow_none_widening: bool = False) -> List[Sequence[str]]:
    token_sets: List[Sequence[str]] = []
    for mapping in maps:
        tokens = _effective_source_tokens(mapping, name, allow_none_widening)
        if tokens is not None:
            token_sets.append(tokens)
    return token_sets


def _intersect_source_token_sets(token_sets: Sequence[Sequence[str]], options: Mapping[str, bool], directive_name: Optional[str] = None) -> List[str]:
    restrictive_sets: List[List[str]] = []
    exact_none_seen = False
    for tokens in token_sets:
        non_none = [token for token in tokens if not _none_token(token)]
        if any(_none_token(token) for token in tokens):
            exact_none_seen = True
        if non_none or len(tokens) == 0:
            restrictive_sets.append(non_none)
    if exact_none_seen and not options["allow_none_widening"]:
        return ["'none'"]
    if not restrictive_sets:
        return ["'none'"]
    strict_dynamic_merge = directive_name in _STRICT_DYNAMIC_MERGE_DIRECTIVES
    strict_dynamic_states = []
    if strict_dynamic_merge:
        strict_dynamic_states = [any(_strict_dynamic_token(token) for token in tokens) for tokens in token_sets]
        if any(strict_dynamic_states) and not all(strict_dynamic_states) and not any(len(tokens) == 0 for tokens in restrictive_sets):
            raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "cannot merge script source lists with mixed 'strict-dynamic' execution models")
    strict_dynamic_intersection = strict_dynamic_merge and bool(strict_dynamic_states) and all(strict_dynamic_states)
    intersection = []
    for token in restrictive_sets[0]:
        if strict_dynamic_intersection and _strict_dynamic_token(token):
            continue
        if all(token in tokens for tokens in restrictive_sets[1:]):
            intersection.append(token)
    result = unique_tokens(intersection)
    if strict_dynamic_intersection:
        result = _strict_dynamic_intersection_order(result, restrictive_sets[0], restrictive_sets)
    if directive_name is not None and any(_unsafe_inline_token(token) for token in result):
        input_suppressed = any(_unsafe_inline_suppressed(tokens, directive_name, False) for tokens in token_sets)
        if input_suppressed and not _unsafe_inline_suppressed(result, directive_name, True):
            result = [token for token in result if not _unsafe_inline_token(token)]
    if not result:
        return ["'none'"]
    _assert_unsafe_inline_allowed(result, options)
    return result


def _intersect_sandbox_token_sets(token_sets: Sequence[Sequence[str]]) -> List[str]:
    if any(len(tokens) == 0 for tokens in token_sets):
        return []
    intersection = [token for token in token_sets[0] if all(token in tokens for tokens in token_sets[1:])]
    return unique_tokens(intersection)


def _union_token_sets(token_sets: Sequence[Sequence[str]]) -> List[str]:
    union: List[str] = []
    for tokens in token_sets:
        union.extend(tokens)
    return unique_tokens(union)


def _same_source_tokens(first: Sequence[str], second: Sequence[str]) -> bool:
    return set(first) == set(second)


def _emit_unrepresented_fallbacks(merged: Dict[str, List[str]], maps: Sequence[Mapping[str, Sequence[str]]], options: Mapping[str, bool]) -> None:
    for name in CSP_DIRECTIVE_ORDER:
        if name == "default-src" or name not in FETCH_DIRECTIVES:
            continue
        raw_entries: List[Tuple[Sequence[str], str]] = []
        entries: List[Tuple[List[str], str]] = []
        undiscarded_entries: List[Tuple[List[str], str]] = []
        for mapping in maps:
            raw_entry = _effective_source_entry(mapping, name)
            if raw_entry is not None:
                raw_entries.append(raw_entry)
                entries.append(_entry_for_target(raw_entry, name, options["allow_none_widening"]))
                undiscarded_entries.append(_undiscarded_entry_for_target(raw_entry, name, options["allow_none_widening"]))
        if not entries:
            continue
        token_sets = [tokens for tokens, _source in entries]
        undiscarded_token_sets = [tokens for tokens, _source in undiscarded_entries]
        required = _intersect_source_token_sets(token_sets, options, name)
        undiscarded_required = _intersect_source_token_sets(undiscarded_token_sets, options, name)
        worker_url_entries_present = False
        if name == "worker-src":
            none_forced = any(any(_none_token(token) for token in tokens) for tokens, _source in entries) and not options["allow_none_widening"]
            if none_forced:
                required = ["'none'"]
                undiscarded_required = ["'none'"]
            elif any(_worker_entry_uses_strict_script(entry) for entry in raw_entries):
                url_token_sets = []
                undiscarded_url_token_sets = []
                for index, (tokens, _source) in enumerate(entries):
                    raw_tokens, raw_source = raw_entries[index]
                    if raw_source == "script-src" and any(_strict_dynamic_token(token) for token in raw_tokens):
                        continue
                    url_token_sets.append(_without_strict_dynamic(tokens))
                    undiscarded_url_token_sets.append(_without_strict_dynamic(undiscarded_entries[index][0]))
                if url_token_sets:
                    worker_url_entries_present = True
                    required = _intersect_source_token_sets(url_token_sets, options, name)
                    undiscarded_required = _intersect_source_token_sets(undiscarded_url_token_sets, options, name)
            required = _without_strict_dynamic(required)
            undiscarded_required = _without_strict_dynamic(undiscarded_required)
            if not required:
                required = ["'none'"]
            if not undiscarded_required:
                undiscarded_required = ["'none'"]
        current_raw_entry = _effective_source_entry(merged, name)
        current_entry = _entry_for_target(current_raw_entry, name, options["allow_none_widening"]) if current_raw_entry is not None else None
        current_undiscarded_entry = _undiscarded_entry_for_target(current_raw_entry, name, options["allow_none_widening"]) if current_raw_entry is not None else None
        current = current_entry[0] if current_entry is not None else None
        current_undiscarded = current_undiscarded_entry[0] if current_undiscarded_entry is not None else None
        if name == "worker-src":
            current_compare = _without_strict_dynamic(_comparison_source_tokens(current or ()))
            current_undiscarded_compare = _without_strict_dynamic(_comparison_source_tokens(current_undiscarded or ()))
            required_compare = _comparison_source_tokens(required)
            undiscarded_required_compare = _comparison_source_tokens(undiscarded_required)
        else:
            current_compare = _comparison_source_tokens(current or ())
            current_undiscarded_compare = _comparison_source_tokens(current_undiscarded or ())
            required_compare = _comparison_source_tokens(required)
            undiscarded_required_compare = _comparison_source_tokens(undiscarded_required)
        needs_explicit = current is None or not (
            _same_source_tokens(current_compare, required_compare)
            and _same_source_tokens(current_undiscarded_compare, undiscarded_required_compare)
        )
        if name == "worker-src" and worker_url_entries_present and current_raw_entry is not None and _worker_entry_uses_strict_script(current_raw_entry):
            needs_explicit = True
        if name in _WEBKIT_BROADER_WILDCARD_DIRECTIVES and "*" in required:
            inherited_wildcard = any(source == "default-src" and "*" in tokens for tokens, source in entries)
            if inherited_wildcard and (needs_explicit or name in merged):
                raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "cannot represent a default-src wildcard intersection as an explicit " + name + " wildcard without widening WebKit scheme matching")
        if needs_explicit:
            merged[name] = required


def merge_csp(*inputs: object, options: Optional[Mapping[str, Any]] = None) -> str:
    """Merge one-policy CSP strings, parsed values, or directive mappings.

    Source-list directives use restrictive composition. A token survives only
    when every input that restricts that directive contains the same token,
    after CSP fallback directives are taken into account. An empty intersection
    becomes ``'none'``. Inputs that do not restrict a directive do not weaken
    the inputs that do. ``sandbox`` permissions intersect in the same way, with
    an empty permission set represented by a valueless ``sandbox`` directive.
    Reporting and requirement directives are not execution allowlists, so their
    tokens are unioned. The merged output is rebuilt, reparsed, and audited.
    """

    merge_options = _normalize_merge_options(options)
    if len(inputs) == 1 and isinstance(inputs[0], (list, tuple)):
        inputs = tuple(inputs[0])
    if len(inputs) == 0:
        raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "at least one policy is required")
    maps = [_map_from_input(input_value) for input_value in inputs]
    for mapping in maps:
        _validate_mapping_sources(mapping)
    all_names: List[str] = []
    for mapping in maps:
        all_names.extend(mapping.keys())
    merged: Dict[str, List[str]] = {}
    for name in _ordered_names(all_names):
        if name in SOURCE_LIST_DIRECTIVES:
            token_sets = _effective_token_sets(maps, name, merge_options["allow_none_widening"])
            if not token_sets:
                raise CspCageError(CSPCAGE_ERROR_CODES["INVALID_MERGE_INPUT"], "merge input did not provide effective source tokens for " + name)
            merged[name] = _intersect_source_token_sets(token_sets, merge_options, name)
            continue
        token_sets = [mapping[name] for mapping in maps if name in mapping]
        if name == "sandbox":
            merged[name] = _intersect_sandbox_token_sets(token_sets)
        elif name == "trusted-types":
            merged[name] = _intersect_source_token_sets(token_sets, merge_options)
        else:
            merged[name] = _union_token_sets(token_sets)
    _emit_unrepresented_fallbacks(merged, maps, merge_options)
    if "worker-src" in merged:
        worker_tokens = _without_strict_dynamic(merged["worker-src"])
        merged["worker-src"] = worker_tokens if worker_tokens else ["'none'"]
    return build_csp(merged, {
        "require_clean_audit": merge_options["require_clean_audit"],
        "allow_unsafe_inline": merge_options["allow_unsafe_inline"],
    })
