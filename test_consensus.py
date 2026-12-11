#!/usr/bin/env python3
# @name: test-chain-consensus
# @description: Offline unit tests for consensus.py. Proves a 2-1 answer is reported as majority with a named dissenter and never as agreed, that a tie and a plurality-without-majority are reported as split with value None, that an erroring provider is counted no_answer while 2 of 3 still resolve, and that a lone answer claims no consensus. Run: python3 test_consensus.py -v
# @tags: test, consensus, rpc, offline

import unittest

import consensus


def rec(value=None, error=None):
    return {"value": value, "error": error}


class TestMajorityAndSplit(unittest.TestCase):
    def test_two_agree_one_differs_is_majority_with_named_dissenter(self):
        c = consensus.consensus({
            "a": rec("0x64", None),
            "b": rec("0x64", None),
            "c": rec("0x63", None),
        })
        v = consensus.verdict(c)
        print(f"\n  2-1 -> {v['verdict']}  value={c['value']}  "
              f"{c['count']}/{c['answered']} answering, {c['confidence']['label']} queried")
        print(f"       dissenters={c['dissenters']}  reason={v['reason']}")
        self.assertEqual(c["value"], "0x64")
        self.assertEqual(c["count"], 2)
        self.assertEqual(c["answered"], 3)
        self.assertEqual(c["dissenters"], {"c": "0x63"})
        self.assertEqual(c["confidence"]["label"], "2 of 3")
        self.assertEqual(v["verdict"], "majority", "2 of 3 is a majority, not agreement")
        self.assertNotEqual(v["verdict"], "agreed", "a dissenter must never read as agreement")
        self.assertEqual(v["value"], "0x64")

    def test_tie_is_split_and_value_is_never_resolved(self):
        c = consensus.consensus({"a": rec("0x64"), "b": rec("0x63")})
        v = consensus.verdict(c)
        print(f"\n  1-1 -> {v['verdict']}  consensus.value={c['value']}  "
              f"verdict.value={v['value']}  groups={len(c['groups'])}")
        self.assertEqual(v["verdict"], "split")
        self.assertIsNone(c["value"], "a tie has no winner; do not pick one by provider order")
        self.assertIsNone(v["value"], "a split must not hand the caller a value")
        self.assertEqual(len(c["groups"]), 2, "both sides stay visible in groups")
        self.assertEqual(c["confidence"]["label"], "1 of 2")

    def test_plurality_without_majority_is_split_not_the_most_common_value(self):
        c = consensus.consensus({
            "a": rec("0x64"), "b": rec("0x64"),
            "c": rec("0x63"), "d": rec("0x62"),
        })
        v = consensus.verdict(c)
        print(f"\n  2-1-1 -> {v['verdict']}  value={c['value']}  count={c['count']}  "
              f"groups={[(g['value'], g['count']) for g in c['groups']]}  "
              f"dissenters={c['dissenters']}")
        self.assertEqual(v["verdict"], "split",
                         "2 of 4 is a plurality, not a majority - never resolved silently")
        self.assertIsNone(c["value"], "the plurality must not reach the value field")
        self.assertEqual(c["count"], 0)
        self.assertEqual(c["confidence"]["label"], "2 of 4")
        self.assertEqual(c["dissenters"], {"c": "0x63", "d": "0x62"})
        self.assertIn("NOT resolved", v["reason"])

    def test_three_way_split(self):
        c = consensus.consensus({"a": rec("0x1"), "b": rec("0x2"), "c": rec("0x3")})
        v = consensus.verdict(c)
        print(f"\n  1-1-1 -> {v['verdict']}  groups={len(c['groups'])}  "
              f"confidence={c['confidence']['label']}")
        self.assertEqual(v["verdict"], "split")
        self.assertIsNone(c["value"])
        self.assertEqual(len(c["groups"]), 3)

    def test_unanimous_is_agreed(self):
        c = consensus.consensus({"a": rec("0x64"), "b": rec("0x64"), "c": rec("0x64")})
        v = consensus.verdict(c)
        print(f"\n  3-0 -> {v['verdict']}  {c['confidence']['label']}")
        self.assertEqual(v["verdict"], "agreed")
        self.assertEqual(c["confidence"]["label"], "3 of 3")
        self.assertEqual(c["dissenters"], {})


class TestNoAnswer(unittest.TestCase):
    def test_one_error_does_not_break_a_two_of_three_answer(self):
        c = consensus.consensus({
            "a": rec("0x64", None),
            "b": rec("0x64", None),
            "c": rec(None, "TimeoutError"),
        })
        v = consensus.verdict(c)
        print(f"\n  2 answers + 1 error -> {v['verdict']}  "
              f"{c['count']}/{c['answered']} answering, {c['confidence']['label']} queried  "
              f"no_answer={c['no_answer']}")
        self.assertEqual(c["answered"], 2)
        self.assertEqual(c["queried"], 3)
        self.assertEqual(c["no_answer"], {"c": "TimeoutError"})
        self.assertEqual(v["verdict"], "agreed")
        self.assertEqual(v["value"], "0x64")
        self.assertEqual(c["confidence"]["label"], "2 of 3",
                         "the down provider still shrinks the confidence denominator")

    def test_two_of_three_down_still_returns_a_named_single_source(self):
        c = consensus.consensus({
            "a": rec("0x64", None),
            "b": rec(None, "HTTP 429"),
            "c": rec(None, "URLError"),
        })
        v = consensus.verdict(c)
        print(f"\n  1 answer + 2 down -> {v['verdict']}  value={c['value']}  "
              f"groups[0]={c['groups'][0]['value']}  confidence={c['confidence']['label']}")
        self.assertEqual(v["verdict"], "unavailable", "a lone answer is not a consensus")
        self.assertIsNone(v["value"], "no corroboration, so no value is blessed")
        self.assertEqual(c["groups"][0]["value"], "0x64",
                         "the single node's answer is still carried in groups, named")
        self.assertEqual(c["answered"], 1)
        self.assertEqual(c["confidence"]["label"], "1 of 3")
        self.assertEqual(sorted(c["no_answer"]), ["b", "c"])

    def test_all_down_is_unavailable(self):
        c = consensus.consensus({"a": rec(None, "TimeoutError"), "b": rec(None, "HTTP 503")})
        v = consensus.verdict(c)
        print(f"\n  0 answers -> {v['verdict']}")
        self.assertEqual(v["verdict"], "unavailable")
        self.assertIsNone(c["value"])
        self.assertEqual(c["answered"], 0)

    def test_rpc_error_and_null_result_are_no_answer_not_values(self):
        c = consensus.consensus({
            "a": rec("0x64"),
            "b": rec(None, "rpc error: {'code': -32000}"),
            "c": rec(None, "null result"),
        })
        print(f"\n  rpc-error + null -> answered={c['answered']} no_answer={sorted(c['no_answer'])}")
        self.assertEqual(c["answered"], 1)
        self.assertEqual(sorted(c["no_answer"]), ["b", "c"])


class TestGatherPin(unittest.TestCase):
    def test_the_pin_reaches_every_request_and_errors_are_recorded(self):
        seen = []

        def fake(url, payload, **kw):
            seen.append((url, payload, kw))
            if url.endswith("down"):
                return None, "TimeoutError"
            return {"jsonrpc": "2.0", "id": 1, "result": "0x64"}, None

        original = consensus.net.post_json
        consensus.net.post_json = fake
        try:
            g = consensus.gather([("a", "http://up"), ("b", "http://down")],
                                 "eth_getBalance", ["0x" + "11" * 20], 26599846)
        finally:
            consensus.net.post_json = original
        v = consensus.verdict(consensus.consensus(g))
        print(f"\n  gather -> block={g['block']} params_tail={seen[0][1]['params'][-1]} "
              f"a={g['results']['a']['value']} b={g['results']['b']['error']} -> {v['verdict']}")
        self.assertEqual(len(seen), 2, "every provider is asked, none skipped")
        for _, payload, kw in seen:
            self.assertEqual(payload["method"], "eth_getBalance")
            self.assertEqual(payload["params"][-1], hex(26599846),
                             "the pinned block must be in the request, not 'latest'")
            self.assertIs(kw.get("browser"), False, "RPC nodes take the plain UA")
        self.assertEqual(g["block"], 26599846)
        self.assertEqual(g["results"]["b"]["error"], "TimeoutError")
        self.assertEqual(v["verdict"], "unavailable", "one answer is not a consensus")


class TestValueIdentity(unittest.TestCase):
    def test_hex_case_is_the_same_value(self):
        c = consensus.consensus({"a": rec("0x00DeAd"), "b": rec("0x00dead")})
        print(f"\n  hex case -> {c['answered']} answered, value={c['value']}")
        self.assertEqual(c["answered"], 2)
        self.assertEqual(c["dissenters"], {})

    def test_leading_zero_quantities_are_not_folded(self):
        c = consensus.consensus({"a": rec("0x2a"), "b": rec("0x0000002a")})
        v = consensus.verdict(c)
        print(f"\n  0x2a vs 0x0000002a -> {v['verdict']} (ABI data is not the quantity)")
        self.assertEqual(v["verdict"], "split", "a false agreement is worse than a loud split")

    def test_gather_envelope_and_plain_mapping_agree(self):
        plain = {"a": rec("0x64"), "b": rec("0x64")}
        envelope = {"method": "eth_getBalance", "block": 42, "params": [],
                    "results": plain}
        self.assertEqual(consensus.consensus(plain)["value"],
                         consensus.consensus(envelope)["value"])
        self.assertEqual(consensus.consensus(envelope)["block"], 42)



    def test_malformed_record_raises_instead_of_verdicting(self):
        """A tuple is not a record. It must raise, not produce a confident 'split'."""
        for bad in ({"a": ("0x64", None)}, {"a": None}, {"a": "0x64"}, {"a": 42}):
            with self.assertRaises(TypeError, msg=f"{bad!r} should raise"):
                consensus.consensus(bad)

if __name__ == "__main__":
    unittest.main(verbosity=2)
