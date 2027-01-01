# How `play` works, and how well

How [learning from normal play](PLAY.md) works inside, and what was measured. You don't need this page to use the command.

## How it works

1. Every few seconds the recorder reads all memory that the game can change, spread over that time so that the game never waits for it, and compares it with its own copy. Each 32-bit number that changed is written down with the times of the looks before and after.
2. In between, about once a second, it glances at the pages where a small whole number changed lately. The rounds in a gun change several times between two looks. A glance sees each of them.
3. A game changes thousands of numbers in every picture. A number that changes in nearly every look is left out, unless few others in its page do that. A page of which a third changed at once holds something else now, and is left out for that look.
4. A number from the screen has to stand at the place at that time, as a whole number of one, two or four bytes, a decimal, or in tenths or hundredths. When the value moved on between two looks, it is enough that it went past the number, but at least three notes, or half of them, have to fit exactly. Notes in a row with the same number count as one, and one such number in five may be wrong. A time can be an hour with the minute behind it, or one number of hours, minutes or seconds.
5. Places that fit get more weight when other numbers of the same screen fit close by. How much depends on how many numbers there are around the place and how common each one is, so a table with all numbers from 1 to 99 says nothing. Places that fit badly get none of it: what a screen is drawn from has all of its numbers side by side for a moment.
6. When several numbers are sure of one part of the memory, the others are looked for there once more. Many games keep a copy for the screen, so up to four parts that are about as good are all looked at.
7. For things that happened, each member gets a score: how much more likely its changes are if it belongs to that than if it changes at random as often as it does at other times. Below 3 is no more than chance and is not listed.

## Measured

**A large commercial game**, Red Dead Redemption 2 in Story Mode, on a PC with 32 GB: somebody played for 11 minutes, started the game again and played for 6 more. They bought, fought, robbed and greeted people, and spoke into the microphone. An AI model read the pictures and the voice and wrote 351 notes before it saw any result.

| What | Notes, first and second session | Result |
| --- | --- | --- |
| Money | 34 and 1 | The right way came first. Two ways held after the restart, both right |
| Bounty | 34 and 2 | The right way came first. Five held, all with the right amount |
| Rounds for the revolver, in all | 59 and 16 | The second session found it and it held in the first one, tried [the other way round](PLAY.md#again-after-a-restart). Two ways, both right |
| Rounds loaded, and in reserve | 55 and 14 each | Not found |
| Time of day | 3 and 1 | Not found, it was on the screen too rarely |
| 13 things that happened, such as shooting or greeting | 41 and 14 | None proven. Most happened one to five times |

The money and the bounty did not change in the second session, so each was tested with one amount there. What was right was judged with the amount on the screen at the end, and for the money with what was known from before. The first version of the analysis put the money seventh, missed the bounty and stopped for lack of memory. **The rules were then changed on these two recordings**, so another game can turn out worse.

- The game did not crash and the player noticed no stutter. The frame rate was not measured.
- A look read 4.6 to 4.9 GB and took 9.5 seconds. The recorder needed 5.5 to 5.7 GB of memory.
- 105 million changes in 11 minutes took 0.5 GB, and 16 in 100 were left out as too many. The copy of the memory took 2 GB.
- `play` took four minutes and 7.6 GB for the first session, and one minute and 6.1 GB for the second.
- A compiler that started in between used up the memory, and the first session had to be ended early.

This was the version before the glances, and before numbers of one screen helped each other. **The version now has not run on that game yet.** Why it missed what it missed:

- Loaded rounds change every one to three seconds and a look took 9.5, so most numbers on the screen never were in a look.
- The rounds in reserve are not in the game's memory. It keeps all rounds together and those in the gun.
- The hour and the minute of the clock were in the recording, among more than 20,000 other places that fit three notes as well. The tool did not look for an hour that has the minute beside it.
- For what happened, up to two thousand places fit equally well, because a look says only within ten seconds when something changed.

**Six free games, with the version now.** All ran on Linux with a small recorder around the same code, at a look every 5 or 10 seconds and a glance every second. A script played them. The notes were made from the numbers that the game had at that moment, so none is misread. "Right" is the place that the source names.

| Game | Recorded after the start | Result |
| --- | --- | --- |
| AssaultCube, a shooter | three times 4 minutes | Rounds loaded, rounds in reserve and health came first in all three. With looks alone, in three other recordings, the loaded rounds were missed twice. For each fall of the loaded rounds, the game's count of shots came first |
| Dungeon Crawl, a role-playing game | 2 minutes | Nine of ten numbers of the character first or tied with a copy, also three attributes that never changed and take one byte each. The tenth came third |
| FreedroidRPG, a role-playing game | 2 minutes | All ten numbers of the character page that were not 0 came first or tied with their twin. The time of day was not found |
| Red Eclipse, a shooter | 2 minutes, 26 notes | Health and the rounds of two of three guns came first. The third gun was missed. The version before found only health |
| Endless Sky, trading | 2 minutes | Money and three sorts of cargo came first. The free space, which the game works out for the screen, was not found |
| Luanti, a building game | 2 minutes | The counts of three things in the bag were all among the first three, which are copies of each other. Its clock counts thousandths of an hour and was not found |

**How blind that was.** The rules were tuned on the first two. The other four were each tried first without any change to the rules. FreedroidRPG then put health and stamina first and the rest of the page third to sixth, Red Eclipse was as in the table with health second behind a copy, Endless Sky had the money first and the cargo far down, and Luanti was as in the table. FreedroidRPG and Endless Sky each showed a mistake that was then corrected, and the table is from after that, so for those two it is not blind.

**Only the last minute of the same recordings.** FreedroidRPG, where the health changed and the page was noted ten times: all ten numbers first or tied with their twin. Dungeon Crawl, where nothing on the page changed but the count of turns: seven of ten first, two second, the turns fourth. Red Eclipse: health and two guns first. Luanti: the same as with all of it. Endless Sky, where nothing changed: only the money. One rule was corrected on Dungeon Crawl for this.

**One copy of the memory and one page of numbers**, without any play: in Dungeon Crawl seven of ten numbers came first, two second and one seventh. In FreedroidRPG the right places came 7th to 35th, among 370 MB. The rules were tuned on both.

The rest ran under Wine, with the version before, on games whose source is known, so that every answer could be checked.

**A free role-playing game** (Flare 1.14, built from source, 105 MB in memory), played by hand for three to five minutes at a time. Five gold readings from the first session led to the player's object and the inventory, the places that the source names. After a restart, `--follow` read the right gold at each of three purchases, and all the ways held. Health fills up all the time there, so it is another number in every look. Five readings from a fight led to the player's health, eight more agreed, and after another restart `--follow` had the number of the screen in nine of ten pictures. The tenth was taken in the moment of a blow.

**A made-up town** with 600 villagers, six million numbers that change all the time besides, and an event about every 12 seconds. Five and a half minutes gave 22 notes:

| What | Notes | Result |
| --- | --- | --- |
| Gold | 11 readings | The right way, and the only one |
| Health | 2 readings | The right way, and the only one |
| Reputation goes up | 4 times | The right member came first of all |
| A villager gets angry, another one each time | 5 times | The villagers' opinion of the player came first of all |

**An hour of the same town**, with an event about every 25 seconds, ran without a break. Gold after 52 readings, reputation after 33 times and the villagers' opinion after 28 came first again. The changes took 5 MB. This ran with the first version, which missed the health (see below).

**Cost.** The recorder spreads its reading over the time between two looks:

| | Town, 34 MB | Town with 3 GB more |
| --- | --- | --- |
| Time for a frame, without and with the recorder | 15.2 and 15.1 ms | 14.6 and 16.5 ms |
| Memory of the recorder | not measured | 3.4 GB |
| `play` afterwards | 2 seconds | 17 seconds |

The changes took 2 MB for five minutes. The copy of the memory is written once at the end and every 20 minutes, up to the size of the game's data. Pictures took 4 MB for three minutes at 640 by 480, and larger windows take more.

A first version left out what changes in every look, and missed the health in both. The rules were tuned on these two games as well.
