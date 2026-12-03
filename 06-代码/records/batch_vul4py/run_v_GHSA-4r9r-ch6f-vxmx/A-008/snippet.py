def initialize_pickle_file(path: str, obj: Any, version: int):
    if not os.path.exists(path):
        with open(path, "wb") as file:
            pickle.dump(obj, file, protocol=version)
