//! Resolution-independent illustration and navigation glyphs.
use super::*;
use egui::{pos2, vec2, Rect, Shape, Stroke};

pub(super) fn icon(ui: &Ui, center: egui::Pos2, label: &str, color: Color32) {
    let p = ui.painter();
    let point = |x: f32, y: f32| center + vec2(x - 9., y - 9.);
    let stroke = Stroke::new(1.55_f32, color);
    let line = |points: &[(u8, u8)]| {
        p.add(Shape::line(
            points
                .iter()
                .map(|&(x, y)| point(x.into(), y.into()))
                .collect(),
            stroke,
        ));
    };
    match label {
        "Home" => line(&[
            (1, 8),
            (9, 1),
            (17, 8),
            (16, 8),
            (16, 16),
            (11, 16),
            (11, 11),
            (7, 11),
            (7, 16),
            (2, 16),
            (2, 8),
            (1, 8),
        ]),
        "Open…" => line(&[
            (2, 15),
            (1, 3),
            (7, 3),
            (9, 5),
            (15, 5),
            (15, 8),
            (17, 8),
            (15, 15),
            (2, 15),
            (4, 8),
            (15, 8),
        ]),
        "Project setup" => {
            p.circle_stroke(center, 7.6, stroke);
            line(&[(5, 9), (13, 9)]);
            line(&[(9, 5), (9, 13)]);
        }
        "Overview" => {
            for x in [2, 10] {
                for y in [2, 10] {
                    line(&[(x, y), (x + 5, y), (x + 5, y + 5), (x, y + 5), (x, y)]);
                }
            }
        }
        "Name search" => {
            p.circle_stroke(point(7., 7.), 5.5, stroke);
            line(&[(11, 11), (17, 17)]);
        }
        "Investigations" => {
            line(&[(4, 4), (13, 9), (4, 14)]);
            for (x, y) in [(4., 4.), (13., 9.), (4., 14.)] {
                p.circle(point(x, y), 2.7, RAIL, stroke);
            }
        }
        "Evidence" => {
            line(&[(4, 1), (14, 1), (14, 17), (9, 13), (4, 17), (4, 1)]);
            line(&[(6, 7), (8, 9), (12, 5)]);
        }
        "Saved jobs" => {
            p.circle_stroke(center, 7., stroke);
            line(&[(9, 5), (9, 9), (12, 11)]);
        }
        "Assistant setup" => {
            line(&[
                (2, 2),
                (16, 2),
                (16, 12),
                (9, 12),
                (5, 16),
                (5, 12),
                (2, 12),
                (2, 2),
            ]);
            for x in [6., 9., 12.] {
                p.circle_filled(point(x, 7.), 0.9, color);
            }
        }
        "Patch evidence" => {
            line(&[(4, 2), (4, 16)]);
            line(&[(14, 2), (14, 7), (4, 12)]);
            for (x, y) in [(4., 3.), (4., 15.), (14., 3.)] {
                p.circle(point(x, y), 2., RAIL, stroke);
            }
        }
        "Build comparison" => {
            line(&[(2, 5), (16, 5), (12, 1)]);
            line(&[(16, 13), (2, 13), (6, 17)]);
        }
        "Library example" => {
            line(&[
                (9, 1),
                (15, 10),
                (12, 10),
                (16, 14),
                (2, 14),
                (6, 10),
                (3, 10),
                (9, 1),
            ]);
            line(&[(9, 14), (9, 17)]);
        }
        "Ledger lab" => {
            for (x, y) in [(3, 10), (9, 3), (15, 7)] {
                line(&[(x, y), (x, 16)]);
            }
        }
        "1. Pick Game" => {
            p.circle_stroke(center, 7.6, stroke);
            line(&[(5, 9), (13, 9)]);
            line(&[(9, 5), (9, 13)]);
        }
        "2. Analyze" => {
            for x in [2, 10] {
                for y in [2, 10] {
                    line(&[(x, y), (x + 5, y), (x + 5, y + 5), (x, y + 5), (x, y)]);
                }
            }
        }
        "3. Goals Board" => {
            p.circle_stroke(center, 7.5, stroke);
            line(&[(5, 9), (8, 12), (13, 6)]);
        }
        "4. Export & Sync" => {
            line(&[(9, 14), (9, 3)]);
            line(&[(5, 7), (9, 3), (13, 7)]);
            line(&[(3, 15), (15, 15)]);
        }
        "Advanced Inspector" | "Guided Mode" => {
            line(&[(2, 5), (16, 5)]);
            line(&[(2, 13), (16, 13)]);
            p.circle(point(6., 5.), 2.2, RAIL, stroke);
            p.circle(point(12., 13.), 2.2, RAIL, stroke);
        }
        name if name == "Compatibility"
            || name.ends_with(" check")
            || name.ends_with("diagnostics") =>
        {
            p.circle_stroke(center, 7.5, stroke);
            line(&[(5, 9), (8, 12), (13, 6)]);
        }
        _ => {
            line(&[(3, 1), (11, 1), (15, 5), (15, 17), (3, 17), (3, 1)]);
            line(&[(6, 8), (12, 8)]);
            line(&[(6, 12), (10, 12)]);
        }
    }
}

pub(super) fn landscape(ui: &mut Ui, forest: bool) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 88.), egui::Sense::hover());
    let p = ui.painter_at(r);
    let palette = if forest {
        [0xd9eee6, 0xfff8d1, 0xa4cfc3, 0x629e92, 0x357871, 0x174b4d]
    } else {
        [0xf9dbc0, 0xfff3cc, 0xeda472, 0xcd7050, 0x994841, 0x593038]
    };
    let color = |i: usize| {
        let c: u32 = palette[i];
        Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
    };
    let at = |x: f32, y: f32| pos2(r.left() + r.width() * x / 400., r.top() + y);
    let polygon = |v: &[(f32, f32)], i| {
        p.add(Shape::convex_polygon(
            v.iter().map(|&(x, y)| at(x, y)).collect(),
            color(i),
            Stroke::NONE,
        ));
    };
    p.rect_filled(
        r,
        egui::CornerRadius {
            nw: 9,
            ne: 9,
            sw: 0,
            se: 0,
        },
        color(0),
    );
    p.circle_filled(at(if forest { 112. } else { 291. }, 33.), 21., color(1));
    // Layer adjacent trapezoids to retain the valleys of each ridgeline.
    let ridge = |v: &[(f32, f32)], i| {
        for w in v.windows(2) {
            let [(a, b), (c, d)] = [w[0], w[1]];
            polygon(
                &[(a - 0.6, b), (c + 0.6, d), (c + 0.6, 90.), (a - 0.6, 90.)],
                i,
            );
        }
    };
    if forest {
        ridge(
            &[
                (0., 33.),
                (42., 25.),
                (78., 31.),
                (140., 54.),
                (210., 34.),
                (267., 38.),
                (360., 18.),
                (400., 23.),
            ],
            2,
        );
        ridge(
            &[
                (0., 53.),
                (50., 48.),
                (106., 54.),
                (178., 68.),
                (225., 63.),
                (320., 47.),
                (400., 43.),
            ],
            3,
        );
        for (x, y, w) in [(261., 34., 7.), (278., 20., 9.), (297., 38., 6.)] {
            p.rect_filled(
                Rect::from_min_max(at(x - w, y), at(x + w, 66.)),
                0.,
                color(4),
            );
            polygon(&[(x - w - 3., y), (x, y - 15.), (x + w + 3., y)], 5);
            p.rect_filled(
                Rect::from_min_max(at(x - 1.5, y + 5.), at(x + 1.5, y + 10.)),
                0.,
                color(1),
            );
        }
        ridge(
            &[
                (0., 42.),
                (46., 52.),
                (118., 73.),
                (174., 76.),
                (239., 58.),
                (284., 51.),
                (327., 55.),
                (400., 71.),
            ],
            4,
        );
    } else {
        ridge(
            &[
                (0., 40.),
                (52., 25.),
                (87., 35.),
                (122., 21.),
                (174., 39.),
                (201., 28.),
                (246., 46.),
                (304., 36.),
                (355., 24.),
                (400., 37.),
            ],
            2,
        );
        ridge(
            &[
                (0., 51.),
                (70., 42.),
                (105., 49.),
                (160., 12.),
                (173., 24.),
                (181., 22.),
                (240., 57.),
                (267., 54.),
                (315., 46.),
                (345., 53.),
                (400., 43.),
            ],
            3,
        );
        polygon(&[(134., 30.), (160., 12.), (173., 24.), (159., 20.)], 1);
        ridge(
            &[
                (0., 43.),
                (40., 37.),
                (115., 58.),
                (176., 47.),
                (240., 69.),
                (273., 59.),
                (318., 65.),
                (400., 31.),
            ],
            4,
        );
    }
    ridge(
        &[
            (0., 58.),
            (41., 64.),
            (110., 77.),
            (190., 82.),
            (267., 78.),
            (327., 70.),
            (400., 54.),
        ],
        5,
    );
    for (x, y, h) in [
        (6., 65., 38.),
        (22., 66., 51.),
        (37., 70., 29.),
        (57., 73., 38.),
        (83., 77., 20.),
        (330., 75., 20.),
        (351., 70., 36.),
        (373., 65., 25.),
        (390., 62., 48.),
    ] {
        for k in 0..3 {
            let top = y - h + k as f32 * h * 0.22;
            let half = h * (0.12 + 0.04 * k as f32);
            polygon(
                &[
                    (x - half, top + h * 0.57),
                    (x, top),
                    (x + half, top + h * 0.57),
                ],
                5,
            );
        }
    }
    for (x, y) in [(207., 17.), (221., 12.), (231., 21.)] {
        p.add(Shape::line(
            vec![at(x - 4., y), at(x, y + 2.), at(x + 4., y - 1.)],
            Stroke::new(1.2_f32, color(5)),
        ));
    }
}
