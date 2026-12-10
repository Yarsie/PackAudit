from .config import GROUPS

CONTEXTUAL_POINTS = {'startup_network_exec': 5.0, 'hidden_background_process': 5.5, 'native_masquerade': 6.0, 'unsafe_deserialization': 5.0, 'credential_store_read': 6.0}
def legacy_score(features, events, complete, config):
    values = {k: {g: 0 for g in groups} for k, groups in GROUPS.items()}
    for group, f in features.items():
        if group in values["metadata"] and f["state"] == "known":
            values["metadata"][group] = int(bool(f["value"]))
    for event in events:
        if event["certainty"] == "confirmed":
            values[event["contour"]][event["group"]] = 1
    enabled = {"M": ("metadata",), "A": ("ast",), "M+A": ("metadata", "ast"),
               "M+A+C": tuple(GROUPS), "full": tuple(GROUPS)}[config.variant]
    weights = {k: (v if k in enabled else 0.0) for k, v in config.weights.items()}
    total = sum(weights.values())
    if total == 0:
        raise ValueError("Selected variant has zero active contour weight")
    weights = {k: v / total for k, v in weights.items()}
    contour_scores = {}
    contributions = []
    for contour, groups in values.items():
        alpha = config.group_weights[contour]
        active = {g: w for g, w in alpha.items() if g not in CONTEXTUAL_POINTS and not g.endswith(("system_to_network", "file_to_network", "socket_to_shell")) and (config.variant != "M+A+C" or not g.startswith("early_"))}
        denominator = sum(active.values())
        if denominator <= 0:
            raise ValueError("Selected variant has zero active group weight")
        contour_scores[contour] = sum(groups[g] * w for g, w in active.items()) / denominator
        for group, w in active.items():
            if groups[group]:
                contributions.append({"contour": contour, "group": group, "points": round(10 * weights[contour] * w / denominator, 6)})
    risk = round(10 * sum(weights[k] * contour_scores[k] for k in weights), 6)
    status = "needs_review" if risk >= config.threshold else ("no_findings_above_threshold" if complete else "incomplete")
    return {"score": risk, "threshold": config.threshold, "status": status,
            "contours": {k: round(v, 6) for k, v in contour_scores.items()}, "groups": values,
            "effective_weights": weights, "contributions": contributions,
            "calibration": "uncalibrated prototype settings; not a probability"}

BEHAVIOR_POINTS = {"secret_to_network": 7.0, "decoded_to_exec": 7.5, "network_to_exec": 8.0, "system_to_network": 6.0, "file_to_network": 5.5, "socket_to_shell": 8.5, "file_to_exec": 6.5}

POSSIBLE_CORRELATION_FACTOR = 0.5
POSSIBLE_CORRELATION_GROUPS = {"decoded_to_exec", "network_to_exec", "file_to_exec", "socket_to_shell"}

def score(features, events, complete, config):
    if config.score_model == "legacy-v1":
        result = legacy_score(features, events, complete, config)
        result["model"] = "legacy-v1"
        return result
    values = {k: {g: 0 for g in groups} for k, groups in GROUPS.items()}
    for group, feature in features.items():
        if group in values["metadata"] and feature["state"] == "known":
            values["metadata"][group] = int(bool(feature["value"]))
    possible_correlations, possible_early = set(), set()
    for event in events:
        if event["certainty"] == "confirmed":
            values[event["contour"]][event["group"]] = 1
        elif event["contour"] == "correlation":
            group = event["group"]
            if group in POSSIBLE_CORRELATION_GROUPS:
                possible_correlations.add(group)
            elif group.startswith("early_") and group[6:] in POSSIBLE_CORRELATION_GROUPS:
                possible_correlations.add(group[6:])
                possible_early.add(group[6:])
    enabled = {"M": {"metadata"}, "A": {"ast"}, "M+A": {"metadata", "ast"},
               "M+A+C": set(GROUPS), "full": set(GROUPS)}[config.variant]
    contributions = []
    for contour, base in (("metadata", {"name_similarity": .8, "short_history": .2, "identity_mismatch": 1.2, "suspicious_metadata": .6}),
                          ("ast", {group: .15 for group in GROUPS["ast"] if group not in CONTEXTUAL_POINTS})):
        factor = config.weights[contour] / {"metadata": .15, "ast": .25}[contour]
        if contour not in enabled:
            continue
        for group, points in base.items():
            if values[contour][group]:
                contributions.append({"contour": contour, "group": group, "points": points * factor * config.group_weights[contour][group]})
    
    weak = sum(c["points"] for c in contributions)
    if weak > 1.5:
        for item in contributions:
            item["points"] *= 1.5 / weak
    candidates = []
    contextual = sorted(((points * config.weights['ast'] / .25 * config.group_weights['ast'][group], group)
                         for group, points in CONTEXTUAL_POINTS.items() if 'ast' in enabled and values['ast'][group]), reverse=True)
    for index, (points, group) in enumerate(contextual):
        contributions.append({'contour': 'ast', 'group': group, 'points': points if index == 0 else min(.3, points)})
    if "correlation" in enabled:
        for group, base in BEHAVIOR_POINTS.items():
            confirmed = bool(values["correlation"][group])
            if not (confirmed or group in possible_correlations):
                continue
            early = config.variant == "full" and (values["correlation"]["early_" + group] or (not confirmed and group in possible_early))
            factor = 1.0 if confirmed else POSSIBLE_CORRELATION_FACTOR
            points = (base + (.5 * config.group_weights["correlation"]["early_" + group] if early else 0)) * config.weights["correlation"] / .60 * config.group_weights["correlation"][group] * factor
            candidates.append((points, group))
    candidates.sort(reverse=True)
    for i, (points, group) in enumerate(candidates):
        if points > 0:
            contributions.append({"contour": "correlation", "group": group, "points": points if i == 0 else min(.3, points)})
    total = sum(c["points"] for c in contributions)
    if total > 10:
        for item in contributions:
            item["points"] *= 10 / total
    for item in contributions:
        item["points"] = round(item["points"], 6)
    risk = min(10, round(sum(c["points"] for c in contributions), 6))
    status = "needs_review" if risk >= config.threshold else ("no_findings_above_threshold" if complete else "incomplete")
    return {"model": "behavioral-v2", "score": risk, "threshold": config.threshold, "status": status,
            "contours": {k: round(sum(c["points"] for c in contributions if c["contour"] == k) / 10, 6) for k in GROUPS},
            "groups": values, "effective_weights": {k: config.weights[k] if k in enabled else 0 for k in GROUPS},
            "contributions": contributions, "calibration": "evidence-priority index; development defaults, not a probability"}
