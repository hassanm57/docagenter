import numpy

from evaluation.convert_midv2020 import (
    bounding_box_of_polygon,
    calculate_box_overlap,
    map_rectangle_to_scan,
)


def test_bounding_box_covers_every_point():
    polygon = [[10, 20], [50, 18], [52, 40], [9, 42]]

    box = bounding_box_of_polygon(polygon)

    assert box == [9, 18, 52, 42]


def test_identical_boxes_overlap_completely():
    assert calculate_box_overlap([0, 0, 10, 10], [0, 0, 10, 10]) == 1.0


def test_separate_boxes_do_not_overlap():
    assert calculate_box_overlap([0, 0, 10, 10], [20, 20, 30, 30]) == 0.0


def test_half_covered_box_overlap():
    # The shared area is 50 and the combined area is 150.
    overlap = calculate_box_overlap([0, 0, 10, 10], [5, 0, 15, 10])

    assert abs(overlap - 50 / 150) < 0.0001


def test_rectangle_is_scaled_and_moved_onto_the_scan():
    # This transform doubles every coordinate and then moves it 100 pixels right.
    double_and_shift = numpy.array([[2, 0, 100], [0, 2, 0], [0, 0, 1]], dtype=numpy.float64)
    rectangle_shape = {"x": 10, "y": 20, "width": 30, "height": 5}

    polygon = map_rectangle_to_scan(rectangle_shape, double_and_shift)

    assert polygon == [[120, 40], [180, 40], [180, 50], [120, 50]]
