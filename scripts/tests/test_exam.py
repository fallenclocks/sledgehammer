"""The standing exam has to tell right from wrong before its scores mean anything."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

EXAM = Path(__file__).resolve().parents[1] / "exam"
sys.path.insert(0, str(EXAM))
import exam  # noqa: E402
import live  # noqa: E402
import score  # noqa: E402

WANTED = dict(
    things={"player": dict(one=True, root="player_root")},
    values={"character.health": dict(reads="health"), "player.gold": dict(item="gold"),
            "character.max_health": dict(reads="max_health")},
    functions=["game.save_game", "game.load_game", "game.world_loaded"])
# The player is at 0x5000, through the global at 0x100. Health is 0x10 into it.
MEMORY = {0x100: 0x5000, 0x180: 0x5000, 0x300: 0x7000}
KEY = dict(player=[[0x100, 0]], functions={"game.save_game": [0x900], "game.load_game": [0xA00], "game.world_loaded": []},
           values={"character.health": dict(type="i32", divide=1, at=[[0x100, 0x10]]),
                   "player.gold": dict(type="i32", divide=100, at=[[0x200]])})


def follow(path):
    at = path[0]
    for step in path[1:]:
        if at not in MEMORY:
            raise OSError("empty pointer")
        at = MEMORY[at] + step
    return at


def table(health=0x10, root=0x100, kind="i32", gold=0x200, divide=100, save=0x900):
    """A draft library as the tool writes it, right unless the test says otherwise."""
    return dict(
        ids={"player_root": dict(kind="data"), "character.health": dict(kind="offset", field=dict(type=kind)),
             "player.gold": dict(kind="data"), "game.save_game": dict(kind="function")},
        builds={"x": dict(offsets={"player_root": hex(root), "character.health": hex(health),
                                   "player.gold": hex(gold), "game.save_game": hex(save)})},
        gameplay=dict(functions={"health": dict(kind="field", object=["player_root"], field="character.health")},
                      items={"gold": dict(kind="global", parts=[dict(data="player.gold", type="i32", divide=divide)])}))


def judged(made, key=KEY):
    return score.judge(score.places(made, WANTED), key, follow)


class Scorer(unittest.TestCase):
    def test_right_answers_score_and_absent_ones_are_missed(self):
        self.assertEqual(judged(table()), {
            "player": "right", "character.health": "right", "player.gold": "right", "game.save_game": "right",
            "game.load_game": "missed", "game.world_loaded": "not_in_game"})

    def test_another_way_to_the_same_place_is_right(self):
        self.assertEqual(judged(table(root=0x180))["character.health"], "right")

    def test_wrong_answers_are_wrong(self):
        for change, name in ((dict(health=0x14), "character.health"), (dict(root=0x300), "player"),
                             (dict(root=0x400), "player"), (dict(gold=0x204), "player.gold"),
                             (dict(save=0xA00), "game.save_game")):
            with self.subTest(change):
                self.assertEqual(judged(table(**change))[name], "wrong")

    def test_the_right_place_read_the_wrong_way_is_wrong(self):
        self.assertEqual(judged(table(kind="f32"))["character.health"], "wrong")
        self.assertEqual(judged(table(kind="u32"))["character.health"], "right")
        self.assertEqual(judged(table(divide=1))["player.gold"], "wrong")

    def test_where_the_exam_writes_a_number_is_right_as_well(self):
        key = dict(KEY, values=dict(KEY["values"], **{"player.gold": dict(KEY["values"]["player.gold"], at=[[0x999]])}))
        place = dict(type=KEY["values"]["player.gold"]["type"], at=KEY["values"]["player.gold"]["at"][0])
        self.assertEqual(judged(table(), key)["player.gold"], "wrong")
        self.assertEqual(judged(table(), dict(key, write={"player.gold": place}))["player.gold"], "right")
        other = dict(key, write={"player.gold": dict(place, type="f64")})
        self.assertEqual(judged(table(), other)["player.gold"], "wrong")

    def test_a_value_without_its_way_is_incomplete(self):
        made = table()
        del made["gameplay"]["functions"]["health"]
        self.assertEqual(judged(made)["character.health"], "incomplete")

    def test_an_answer_for_what_the_game_does_not_have_is_wrong(self):
        made = table()
        made["ids"]["game.world_loaded"] = dict(kind="function")
        made["builds"]["x"]["offsets"]["game.world_loaded"] = "0x1"
        self.assertEqual(judged(made)["game.world_loaded"], "wrong")

    def test_an_empty_table_is_missed_and_never_wrong(self):
        self.assertEqual(set(judged(dict(ids={}, builds={})).values()), {"missed", "not_in_game"})

    def test_ranks(self):
        found = dict(functions={"game.save_game": [dict(rva="0x1"), dict(rva="0x900")], "game.load_game": []})
        self.assertEqual(score.ranks(found, KEY), {"game.save_game": 2, "game.load_game": 0, "game.world_loaded": 0})

    def test_ranks_of_places(self):
        state = dict(numbers={
            "character.health": dict(places=[
                dict(kind=0, offset=0x14, type="i32", **{"from": [[0, []]]}),
                dict(kind=0, offset=0x10, type="i32", **{"from": [[0, []]]})]),
            "player.gold": dict(places=[{"global": 0x200, "type": "i32", "divide": 1},
                                        {"global": 0x200, "type": "i32", "divide": 100}])})
        world = dict(kinds=[dict(ways=[{"global": 0x100}])])
        self.assertEqual(score.number_ranks(state, KEY, world, follow),
                         {"character.health": 2, "player.gold": 2})

    def test_systems(self):
        found = dict(systems=[dict(id="money", trust="sure"), dict(id="shops", trust="hint"),
                              dict(id="magic", trust="likely"), dict(id="food", trust="sure", **{"from": "own_word"})])
        self.assertEqual(score.systems(found, ["money", "shops", "food"]),
                         dict(expected=3, named=1, hint=1, missed=1, not_on_list=1))


def result(right="right", **more):
    required = {n: "missed" for n in score.REQUIRED}
    required["player"] = right
    return dict(dict(id="a", set="practice", minutes=1, stages={"play": dict(
        required=required, ranks={"player.gold": 3}, systems=dict(expected=2, named=1, hint=0, missed=1))}), **more)


def exam_of(*results, exam_id="e", failed=0):
    sets = {s: score.total([r for r in results if r["set"] == s]) for s in {r["set"] for r in results}}
    return dict(exam=exam_id, wanted_sha256="w", failed=failed, sets=sets,
                games=[exam.seal(r) if r["set"] == "held-out" else r for r in results])


class Compare(unittest.TestCase):
    def test_the_same_twice_is_not_worse(self):
        self.assertEqual(score.compare(exam_of(result()), exam_of(result()))[1], [])

    def test_better_is_not_worse_and_is_told(self):
        lines, worse = score.compare(exam_of(result("missed")), exam_of(result()))
        self.assertEqual(worse, [])
        self.assertTrue(any("player: missed -> right" in line for line in lines))

    def test_lost_and_wrong_answers_are_worse(self):
        for before, after in (("right", "missed"), ("missed", "wrong"), ("right", "incomplete")):
            with self.subTest(after):
                self.assertTrue(score.compare(exam_of(result(before)), exam_of(result(after)))[1])

    def test_a_gain_in_one_game_does_not_hide_a_loss_in_another(self):
        old = exam_of(result("missed"), result(id="b"))
        new = exam_of(result(), result("missed", id="b"))
        self.assertEqual(score.compare(old, new)[1], ["b, player"])

    def test_a_held_out_loss_shows_without_its_name(self):
        hidden = dict(id="secret", set="held-out")
        lines, worse = score.compare(exam_of(result(**hidden)), exam_of(result("wrong", **hidden)))
        self.assertTrue(worse)
        self.assertNotIn("secret", " ".join(lines + worse))

    def test_another_exam_or_an_unfinished_game_is_said(self):
        self.assertIn("exam", score.compare(exam_of(result()), exam_of(result(), exam_id="f"))[1])
        self.assertTrue(score.compare(exam_of(result()), exam_of(result(), failed=1))[1])


class HeldOut(unittest.TestCase):
    def test_the_seal_keeps_name_details_and_errors(self):
        told = json.dumps(exam.seal(result(id="secret", set="held-out", error="secret.exe did not start")))
        self.assertNotIn("secret", told)
        self.assertNotIn("stages", told)

    def test_a_held_out_game_does_not_sit_alone(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "g.json").write_text(json.dumps(dict(schema="sledgehammer.exam-game/1", id="g", set="held-out")))
            (folder / "want.json").write_text("{}")
            with self.assertRaisesRegex(SystemExit, "never sits alone"):
                exam.main(["run", "--games", str(folder), "--shelf", str(folder), "--tool", str(folder), "--want",
                           str(folder / "want.json"), "--out", str(folder / "out"), "--set", "all", "--only", "g"])

    def test_the_repository_names_no_held_out_game(self):
        for game in exam.load_games([EXAM / "games"]):
            self.assertEqual(game["set"], "practice", game["id"])


class Operator(unittest.TestCase):
    def decide(self, state, functions, matches, answered=None, asks=()):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            files = {"state.json": state, "candidates.json": dict(functions=functions),
                     "answers.json": dict(values={}, things={}, functions=answered or {})}
            for name, what in files.items():
                (work / name).write_text(json.dumps(what))
            tool = SimpleNamespace(work=work, matches=matches, asks=asks, read=lambda n: json.loads((work / n).read_text()))
            exam.decide(tool, WANTED)
            return json.loads((work / "answers.json").read_text())

    def test_takes_only_what_the_tool_settled(self):
        place = dict(kind=4, offset=16, type="i32", divide=1, **{"from": [[4, []], [2, [8]]]})
        state = dict(numbers={"character.health": dict(places=[place]), "player.gold": dict(places=[place, place])})
        got = self.decide(state, {}, {"character.health": True, "player.gold": False})
        self.assertEqual(list(got["values"]), ["character.health"])
        self.assertEqual(got["things"], {}, "one number gives only the thing that holds it")

    def test_the_player_is_the_nearest_thing_that_leads_to_all_its_numbers(self):
        def place(*things):
            return dict(kind=things[0], offset=16, type="i32", **{"from": [[t, []] for t in things]})
        state = dict(numbers={"character.health": dict(places=[place(4, 7, 2)]), "player.gold": dict(places=[place(5, 7, 2)])})
        got = self.decide(state, {}, {"character.health": True, "player.gold": True})
        self.assertEqual(got["things"]["player"]["kind"], 7)

    def test_without_a_player_a_number_is_given_by_its_full_way(self):
        spots = [dict(kind=4, offset=16, type="i32", **{"from": [[4, []]]}),
                 {"global": 0x100, "steps": [8], "offset": 16, "type": "i32"}]
        got = self.decide(dict(numbers={"player.gold": dict(places=spots)}), {}, {"player.gold": True})
        self.assertEqual(got["values"]["player.gold"]["global"], "0x100")
        self.assertNotIn("kind", got["values"]["player.gold"])

    def test_without_kinds_the_player_is_the_one_thing_that_holds_all_its_numbers(self):
        def way(root, *steps, offset=16):
            return {"global": root, "steps": list(steps), "offset": offset, "type": "i32"}
        state = dict(numbers={"character.health": dict(places=[way(0x200, 8), way(0x100, offset=4)]),
                              "player.gold": dict(places=[way(0x200, 24), way(0x100)])})
        both = {"character.health": True, "player.gold": True}
        player = self.decide(state, {}, both)["things"]["player"]
        self.assertEqual((player["global"], player["steps"]), ("0x100", []))
        state["numbers"]["player.gold"]["places"].pop()
        self.assertEqual(self.decide(state, {}, both)["things"], {})

    def test_an_answer_changes_only_when_the_tool_asks_again(self):
        found = {"game.save_game": [dict(rva="0x2", score=70)]}
        old = {"game.save_game": dict(rva="0x1", why="its name")}
        for asks, rva in (((), "0x1"), (("game.save_game",), "0x2")):
            got = self.decide(dict(numbers={}), found, {}, json.loads(json.dumps(old)), asks)
            self.assertEqual(got["functions"]["game.save_game"]["rva"], rva)

    def test_a_tie_or_a_weak_name_is_no_answer(self):
        functions = {"game.save_game": [dict(rva="0x1", score=40), dict(rva="0x2", score=40)],
                     "game.load_game": [dict(rva="0x3", score=20)],
                     "game.world_loaded": [dict(rva="0x4", score=40), dict(rva="0x5", score=30)]}
        self.assertEqual(list(self.decide(dict(numbers={}), functions, {})["functions"]), ["game.world_loaded"])


class Saves(unittest.TestCase):
    def test_every_start_gets_the_same_save_and_keeps_what_is_not_a_save(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder, "from"), Path(folder, "to")
            source.mkdir()
            (target / "Save").mkdir(parents=True)
            (source / "one.sav").write_text("new")
            (target / "Save/old.sav").write_text("old")
            (target / "game.exe").write_text("")
            live.put_save(source, target, ["Save/*"])
            self.assertEqual(sorted(p.name for p in target.rglob("*") if p.is_file()), ["game.exe", "one.sav"])
            live.put_save(source, target)
            self.assertEqual([p.name for p in target.iterdir()], ["one.sav"])


if __name__ == "__main__":
    unittest.main()
