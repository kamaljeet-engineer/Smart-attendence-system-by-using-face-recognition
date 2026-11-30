import face_recognition
import numpy as np

from pathlib import Path
import database


# =====================================
# CONFIGURATION
# =====================================

DATASET_DIR = Path(__file__).parent / "dataset"

# Strict face matching threshold
TOLERANCE = 0.45

# Minimum distance difference between two identities
MATCH_MARGIN = 0.04


# =====================================
# TRAIN FACE RECOGNITION MODEL
# =====================================

def train_model():

    DATASET_DIR.mkdir(exist_ok=True)

    encodings = []
    student_ids = []
    report = []

    students = {
        row["folder_name"]: row
        for row in database.list_students()
    }

    for folder in DATASET_DIR.iterdir():

        if not folder.is_dir():
            continue

        student = students.get(folder.name)

        if student is None:

            report.append(
                f"{folder.name}: Student not registered"
            )

            continue

        for image_path in folder.iterdir():

            if image_path.suffix.lower() not in [
                ".jpg", ".jpeg", ".png"
            ]:
                continue

            try:

                image = face_recognition.load_image_file(
                    str(image_path)
                )

                # Detect faces
                locations = face_recognition.face_locations(
                    image,
                    model="hog"
                )

                # One face per training image
                if len(locations) != 1:

                    report.append(
                        f"{folder.name}/{image_path.name}: "
                        f"Found {len(locations)} faces"
                    )

                    continue

                # Generate encoding
                face_encodings = face_recognition.face_encodings(
                    image,
                    locations
                )

                if not face_encodings:
                    continue

                encodings.append(face_encodings[0])

                student_ids.append(
                    student["student_id"]
                )

            except Exception as error:

                report.append(
                    f"{image_path.name}: {error}"
                )

    if len(encodings) == 0:

        raise ValueError(
            "No valid face images found. "
            "Please check your dataset."
        )

    model = {

        "encodings": np.array(encodings),

        "student_ids": student_ids

    }

    return model, report


# =====================================
# RECOGNIZE MULTIPLE FACES
# =====================================

def recognize_image(image_rgb, model):

    if model is None:

        raise ValueError(
            "Face model is not trained."
        )

    known_encodings = model["encodings"]

    known_ids = model["student_ids"]

    # Detect all faces
    locations = face_recognition.face_locations(
        image_rgb,
        model="hog"
    )

    encodings = face_recognition.face_encodings(
        image_rgb,
        locations
    )

    results = []

    for location, face_encoding in zip(
        locations,
        encodings
    ):

        distances = face_recognition.face_distance(
            known_encodings,
            face_encoding
        )

        # Find minimum distance for each student
        student_distances = {}

        for distance, student_id in zip(
            distances,
            known_ids
        ):

            distance = float(distance)

            if (
                student_id not in student_distances
                or distance < student_distances[student_id]
            ):

                student_distances[student_id] = distance

        ranked = sorted(
            student_distances.items(),
            key=lambda item: item[1]
        )

        if not ranked:

            results.append({

                "location": location,

                "student_id": None,

                "distance": None,

                "status": "unknown"

            })

            continue

        best_id, best_distance = ranked[0]

        # Reject unknown faces
        if best_distance > TOLERANCE:

            status = "unknown"
            matched_id = None

        # Reject ambiguous identities
        elif (
            len(ranked) > 1
            and ranked[1][1] - best_distance < MATCH_MARGIN
        ):

            status = "ambiguous"
            matched_id = None

        else:

            status = "matched"
            matched_id = best_id

        results.append({

            "location": location,

            "student_id": matched_id,

            "distance": best_distance,

            "status": status

        })

    return results


# =====================================
# TEST MODEL
# =====================================

def test_model():

    model, report = train_model()

    print("\nMODEL TRAINING SUCCESSFUL")

    print(
        "Total encodings:",
        len(model["encodings"])
    )

    print(
        "Total students:",
        len(set(model["student_ids"]))
    )

    print("\nSkipped Images:")

    for item in report:

        print(item)

    return model


if __name__ == "__main__":

    database.init_db()

    test_model()