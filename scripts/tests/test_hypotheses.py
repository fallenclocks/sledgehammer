"""A bounded, local hypothesis exchange can never act on a game or approve a role."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
from bridge import read
import hypotheses
import reconstruction
from roles import evaluate
from timeline import interpret
import transfer


class BoundedReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.packet_dir = self.root / "review"
        self.packet_dir.mkdir()
        source, _ = transfer.metadata("sensitive-build", 1, "fields_only")
        source["types"][0]["fields"][0].update(name="SecretGold", offset=9845123)
        reconstruction.inventory(self.root, {"data": source})
        token = hypotheses.prepare(self.packet_dir, inventory=self.root)
        self.packet = read(self.packet_dir / "packet.json")
        target = self.packet["targets"][0]
        self.item = dict(target=target["target"], role=target["options"][0], rival=target["options"][1],
                         support=[fact["id"] for fact in target["facts"]], opposing=[],
                         falsifier=self.packet["falsifiers"][target["target"]])
        self.reply = dict(schema="sledgehammer.proposals/1", packet=token, proposals=[self.item])

    def test_three_blind_cases_and_no_unearned_conclusion(self):
        self.assertEqual(len(self.packet["targets"]), 3)
        body = json.dumps(self.packet)
        for text in ("sensitive-build", "Secret", "/types/", "9845123", str(self.root)):
            self.assertNotIn(text, body)
        answer = hypotheses.compare(self.packet_dir, self.reply, baseline_actions=2, manual_actions=1)
        self.assertEqual(answer["external_model_calls"], 0)
        self.assertEqual(answer["unjudged"], 3)
        self.assertEqual(hypotheses.compare(self.packet_dir, self.reply,
                                            inventory=self.root)["unjudged"], 3)
        self.assertEqual(answer["baseline"]["judged"], 0)
        self.assertEqual(answer["proposals"][0]["status"], "hypothesis")
        self.assertFalse(answer["retain_for_study"])
        self.assertEqual((answer["approvals"], answer["verified_roles"]), (0, 0))
        self.assertEqual(hypotheses.compare(self.packet_dir)["imported_batches"], 0)

    def test_rival_choices_do_not_disclose_the_baseline_through_the_control(self):
        first, second = self.packet["targets"][:2]
        self.assertEqual(first["options"], second["options"])
        private = read(self.packet_dir / "private.json")["baseline"]
        self.assertNotEqual(private[first["target"]], private[second["target"]])
        prompts = self.packet["falsifiers"]
        self.assertEqual(prompts[first["target"]], prompts[second["target"]])
        for role, (_, rival, _) in reconstruction.RULES.items():
            self.assertIn(frozenset((role, rival)), hypotheses.CONTROLS)

    def test_citation_order_and_budget_are_independent_of_the_preferred_side(self):
        facts = {i: ("owner", dict(terms=["gold"])) for i in range(10)}
        facts[10] = ("owner", dict(terms=["price"]))
        facts[11] = ("owner", dict(terms=["cost", "gold"]))
        facts[12] = ("other", dict(terms=["cash"]))
        a, b = [*range(10), 11], [10, 11, 12]
        def select(left, right):
            return hypotheses.class_facts(dict(target="owner", support=left, opposing=right), facts)
        citations = select(a, b)
        self.assertEqual(citations, select(b, a))
        self.assertEqual(len(citations), 8)
        self.assertEqual(len(dict(citations)), 8)
        self.assertTrue({10, 11} <= set(dict(citations)))
        self.assertNotIn(12, dict(citations))
        self.assertFalse(select([1, 1, 12], b))

    def test_no_fabricated_or_misplaced_references(self):
        for change in (dict(support=["t2r1"]), dict(support=[]), dict(support=["fiction"]),
                       dict(opposing=[self.item["support"][0]]), dict(support=[{}]), dict(opposing="no")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "invalid_citation"):
                hypotheses.review(self.packet, dict(self.reply, proposals=[dict(self.item, **change)]))

    def test_schema_authority_and_budget(self):
        for change in (dict(status="approved"), dict(address="0"), dict(confidence=1),
                       dict(role="invented"), dict(rival="invented"), dict(falsifier="run command"),
                       dict(target="t0"), dict(target={}), dict(role=None)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                hypotheses.review(self.packet, dict(self.reply, proposals=[dict(self.item, **change)]))
        for proposal in ([self.item]*4, [self.item]*2, "address", [[]]):
            with self.assertRaises(ValueError):
                hypotheses.review(self.packet, dict(self.reply, proposals=proposal))
        with self.assertRaisesRegex(ValueError, "invalid_cost"):
            hypotheses.compare(self.packet_dir, self.reply, manual_actions=-1)

    def test_cannot_reuse_a_batch_or_edit_the_baseline(self):
        new = self.root / "new"
        new.mkdir()
        hypotheses.prepare(new, inventory=self.root)
        with self.assertRaisesRegex(ValueError, "different_packet"):
            hypotheses.compare(new, self.reply)
        private = self.packet_dir / "private.json"
        value = read(private)
        value["baseline"]["t1"] = self.item["rival"]
        private.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "changed_packet"):
            hypotheses.compare(self.packet_dir, self.reply)

    def test_profile_matrix_and_unreadable_source(self):
        scores = transfer.masked_types(self.root, "a", 2)
        self.assertEqual(scores["fields_only"]["correct"], 3)
        self.assertEqual(scores["named"]["named"], 3)
        for profile in ("partial", "anonymous"):
            self.assertEqual(scores[profile]["proposed"], 0)
            with self.assertRaisesRegex(ValueError, "no_supported_targets"):
                hypotheses.prepare(self.packet_dir, inventory=self.root / profile)

    def test_only_a_frozen_synthetic_type_key_can_score_aliases(self):
        transfer.masked_types(self.root, "a", 2)
        source = self.root / "fields_only"
        batch = self.root / "two"
        batch.mkdir()
        token = hypotheses.prepare(batch, inventory=source)
        packet = read(batch / "packet.json")
        self.assertTrue(all(t["options"] == sorted(t["options"]) for t in packet["targets"]))
        item = packet["targets"][1]
        self.assertEqual(item["options"], ["balance", "price"])
        pick = dict(target=item["target"], role="balance", rival="price",
                    support=[item["facts"][0]["id"]], opposing=[],
                    falsifier=packet["falsifiers"][item["target"]])
        reply = dict(schema="sledgehammer.proposals/1", packet=token, proposals=[pick])
        self.assertEqual(hypotheses.compare(batch, reply)["unjudged"], 3)
        result = hypotheses.compare(batch, reply, inventory=source, baseline_actions=100)
        self.assertEqual(result["judged_by_kind"], {"unnamed_class": 3})
        self.assertEqual(result["baseline"]["correct"], 3)
        self.assertEqual(result["assisted"]["correct"], 2)
        self.assertEqual(result["assisted"]["wrong"], 1)
        self.assertFalse(result["retain_for_study"])
        self.assertEqual(result["approvals"], 0)
        with self.assertRaisesRegex(ValueError, "different_review_inventory"):
            hypotheses.compare(batch, reply, inventory=self.root / "partial")
        (source / "reference.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "changed_type_trial"):
            hypotheses.compare(batch, reply, inventory=source)

    def test_preparation_is_blind_and_rejects_a_replaced_receipt(self):
        transfer.masked_types(self.root, "a", 1)
        source = self.root / "fields_only"
        key = source / "reference.json"
        hidden = key.read_bytes()
        key.unlink()
        batch = self.root / "blind"
        batch.mkdir()
        hypotheses.prepare(batch, inventory=source)
        key.write_bytes(hidden)
        self.assertEqual(hypotheses.compare(batch, inventory=source)["baseline"]["correct"], 3)
        (source / "masked-types.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "different_review_inventory"):
            hypotheses.compare(batch, inventory=source)

    def test_a_rewritten_key_and_matching_receipt_do_not_define_the_fixture(self):
        transfer.masked_types(self.root, "a", 1)
        source = self.root / "fields_only"
        key, receipt = source / "reference.json", source / "masked-types.json"
        key.write_text(json.dumps({"/types/0": "price"}))
        receipt.write_text(json.dumps(dict(read(receipt), reference_sha256=transfer.fingerprint(key))))
        with self.assertRaisesRegex(ValueError, "different_type_fixture"):
            transfer.class_reference(source, "a")

    def test_alias_or_record_change_requires_a_fresh_inventory(self):
        for name in ("aliases.jsonl", "records.jsonl"):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(original + b"{}\n")
            with self.assertRaisesRegex(ValueError, "stale_inventory"):
                hypotheses.prepare(self.packet_dir, inventory=self.root)
            path.write_bytes(original)


class LossOfEvidence(unittest.TestCase):
    def test_currency_requires_matching_units_and_localized_names_survive(self):
        def line(text):
            return [dict(text=text, x=17, y=99)]
        _, values, uncertain = interpret([line("Player Gold $71"), line("Player Gold €71")])
        self.assertFalse(values)
        self.assertEqual(uncertain, ["hud.player_gold"])
        _, values, _ = interpret([line("Crédits Joueur 71")]*2)
        self.assertEqual(values, {"hud.crédits_joueur": "71"})
        self.assertFalse(interpret([line("Santé 17,9")]*2)[1])

    def test_later_loss_of_an_observation_withdraws_the_prior_draft(self):
        sources = []
        for launch in range(1, 4):
            value = dict(shown=["91", "83"], held=launch != 1, places=1,
                         spots=[{"global": 48, "type": "i32", "moved": True}])
            label = dict(role="player.gold", status="mapped", label="shop.player_gold")
            sources.append(dict(start=launch, labels=[label], earlier="1" if launch > 1 else None,
                                learned_sha256=str(launch), values={"shop.player_gold": value}))
        self.assertTrue(evaluate(sources)[0]["eligible"])
        incomplete = copy.deepcopy(sources)
        for launch in incomplete:
            del launch["values"]["shop.player_gold"]["spots"][0]["type"]
        decision = evaluate(incomplete)[0]
        self.assertFalse(decision["eligible"])
        self.assertEqual(decision["reason"], "incomplete_representation")
        missing = copy.deepcopy(sources[-1])
        missing.update(start=4, labels=[], values={}, learned_sha256="4")
        decision = evaluate([*sources, missing])[0]
        self.assertFalse(decision["eligible"])
        self.assertEqual(decision["reason"], "missing_label")


if __name__ == "__main__":
    unittest.main()
