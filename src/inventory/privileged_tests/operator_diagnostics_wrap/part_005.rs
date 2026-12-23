
#[test]
fn operator_diagnostics_wrap_twin_pilot_shared_floor() -> Result<()> {
    let gaps_at = |rounds: u64| -> Vec<GapEvidence> {
        (1..=rounds)
            .map(|round| twin_range_gap("c0", 32 + round - 1, 32 + round, TARGETS))
            .collect()
    };
    ensure!(shared_round_floor(1, &gaps_at(1), "c0", 32));
    ensure!(shared_round_floor(3, &gaps_at(3), "c0", 32));
    ensure!(!shared_round_floor(2, &gaps_at(1), "c0", 32));
    let mut short = gaps_at(4);
    short[3].repeats = 16;
    ensure!(!shared_round_floor(4, &short, "c0", 32));
    ensure!(!shared_round_floor(4, &gaps_at(4), "foreign", 32));
    Ok(())
}
