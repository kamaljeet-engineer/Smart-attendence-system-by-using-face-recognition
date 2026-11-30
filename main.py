import os
import csv
import pickle
import face_recognition
from datetime import datetime

DATASET_DIR = "dataset"
ATTENDANCE_DIR = "attendance"
ENCODING_FILE = "encodings.pickle"

os.makedirs(DATASET_DIR, exist_ok=True)
os.makedirs(ATTENDANCE_DIR, exist_ok=True)


def get_today_count(file_path, name):

    if not os.path.exists(file_path):
        return 0

    count = 0

    with open(file_path, "r") as f:

        reader = csv.reader(f)
        next(reader, None)

        for row in reader:
            if row[0] == name:
                count += 1

    return count


def save_face_image(name, uploaded_file):

    person_dir = os.path.join(DATASET_DIR, name)
    os.makedirs(person_dir, exist_ok=True)

    existing_count = len(os.listdir(person_dir))

    img_path = os.path.join(
        person_dir,
        f"{existing_count + 1}.jpg"
    )

    with open(img_path, "wb") as f:
        f.write(uploaded_file.getbuffer())

    return img_path


def train_model():

    encodings = []
    names = []

    for person in os.listdir(DATASET_DIR):

        person_path = os.path.join(DATASET_DIR, person)

        if not os.path.isdir(person_path):
            continue

        for image_name in os.listdir(person_path):

            img_path = os.path.join(
                person_path,
                image_name
            )

            image = face_recognition.load_image_file(
                img_path
            )

            locations = face_recognition.face_locations(
                image
            )

            if len(locations) != 1:
                continue

            encoding = face_recognition.face_encodings(
                image,
                locations
            )[0]

            encodings.append(encoding)
            names.append(person)

    with open(ENCODING_FILE, "wb") as f:

        pickle.dump(
            {
                "encodings": encodings,
                "names": names
            },
            f
        )

    return True


def mark_attendance(uploaded_file):

    if not os.path.exists(ENCODING_FILE):
        return "Train model first"

    temp_image = "temp.jpg"

    with open(temp_image, "wb") as f:
        f.write(uploaded_file.getbuffer())

    image = face_recognition.load_image_file(
        temp_image
    )

    locations = face_recognition.face_locations(
        image
    )

    if len(locations) != 1:
        return "Only one face allowed"

    encoding = face_recognition.face_encodings(
        image,
        locations
    )[0]

    with open(ENCODING_FILE, "rb") as f:
        data = pickle.load(f)

    distances = face_recognition.face_distance(
        data["encodings"],
        encoding
    )

    best_match = distances.argmin()

    if distances[best_match] > 0.45:
        return "Unknown Face"

    name = data["names"][best_match]

    date = datetime.now().strftime("%Y-%m-%d")

    file_path = os.path.join(
        ATTENDANCE_DIR,
        f"attendance_{date}.csv"
    )

    if not os.path.exists(file_path):

        with open(file_path, "w", newline="") as f:
            csv.writer(f).writerow(
                ["Name", "Time"]
            )

    today_count = get_today_count(
        file_path,
        name
    )

    if today_count >= 2:
        return f"{name} attendance limit reached"

    with open(file_path, "a", newline="") as f:

        csv.writer(f).writerow(
            [
                name,
                datetime.now().strftime("%H:%M:%S")
            ]
        )

    return f"Attendance Marked: {name}"