from sim_risk import score_sim_request


def base_request(**overrides):
    request = {
        "msisdn": "+21600000000",
        "contact_changed_days_ago": None,
        "region": "TN",
        "known_regions": ["TN"],
        "days_since_last_activity": 30,
        "recent_smishing": False,
    }
    request.update(overrides)
    return request


def test_clean_request_is_approved():
    assert score_sim_request(base_request()) == {
        "score": 0,
        "reasons": [],
        "action": "approve",
    }


def test_each_rule_alone_triggers_enhanced_verification():
    cases = (
        ({"contact_changed_days_ago": 1}, 3, "contact details changed"),
        ({"region": "CA"}, 2, "not a known region"),
        ({"days_since_last_activity": 120}, 2, "no activity"),
        ({"recent_smishing": True}, 3, "recent smishing"),
    )
    for overrides, expected_score, expected_reason in cases:
        result = score_sim_request(base_request(**overrides))
        assert result["score"] == expected_score, result
        assert result["action"] == "enhanced_verification", result
        assert any(expected_reason in reason for reason in result["reasons"]), result


def test_all_rules_max_score_and_no_refusal():
    result = score_sim_request(base_request(
        contact_changed_days_ago=2,
        region="CA",
        days_since_last_activity=180,
        recent_smishing=True,
    ))
    assert result["score"] == 10
    assert len(result["reasons"]) == 4
    assert result["action"] == "enhanced_verification"
    assert result["action"] not in {"reject", "refuse", "blocked"}


def test_threshold_boundaries():
    assert score_sim_request(base_request(contact_changed_days_ago=7))["action"] == "enhanced_verification"
    assert score_sim_request(base_request(contact_changed_days_ago=8))["action"] == "approve"
    assert score_sim_request(base_request(days_since_last_activity=90))["action"] == "enhanced_verification"
    assert score_sim_request(base_request(days_since_last_activity=89))["action"] == "approve"


def test_unknown_or_missing_data_is_approved():
    assert score_sim_request({})["action"] == "approve"
    assert score_sim_request({
        "msisdn": "+21600000000",
        "contact_changed_days_ago": None,
        "region": None,
        "known_regions": [],
        "days_since_last_activity": None,
        "recent_smishing": False,
    })["action"] == "approve"


def test_reasons_are_listed_and_scores_add():
    result = score_sim_request(base_request(
        contact_changed_days_ago=3,
        recent_smishing=True,
    ))
    assert result["score"] == 6
    assert len(result["reasons"]) == 2
    assert result["action"] == "enhanced_verification"


def main():
    tests = [
        test_clean_request_is_approved,
        test_each_rule_alone_triggers_enhanced_verification,
        test_all_rules_max_score_and_no_refusal,
        test_threshold_boundaries,
        test_unknown_or_missing_data_is_approved,
        test_reasons_are_listed_and_scores_add,
    ]
    for test in tests:
        test()
    print(f"all {len(tests)} tests pass")


if __name__ == "__main__":
    main()