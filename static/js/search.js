const form = document.querySelector(".search-form");
const from = form.elements.from_city;
const to = form.elements.to_city;
const date = form.elements.date;
const trip = form.elements.trip;
const returnDate = form.elements.return_date;

function updateSearch() {
    for (const [current, other] of [[from, to], [to, from]]) {
        for (const option of current.options) {
            option.disabled = Boolean(option.value && option.value === other.value);
        }
    }
    const roundTrip = trip.value === "round_trip";
    returnDate.closest("div").hidden = !roundTrip;
    returnDate.required = roundTrip;
    returnDate.disabled = !roundTrip;
    returnDate.min = date.value || date.min;
}
form.addEventListener("change", updateSearch);
updateSearch();
