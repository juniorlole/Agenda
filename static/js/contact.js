document.querySelector('#add-user-form').addEventListener('submit', function(event) {
  event.preventDefault();

  let checkboxes = document.querySelectorAll('#id_contact_list input[type="checkbox"]');
  let noCheckboxSelected = true;
  checkboxes.forEach(function(checkbox) {
  if (checkbox.checked) {
    noCheckboxSelected = false;
  }
  });

  if (noCheckboxSelected) {
    alert('Please select at least one user');
    return;
  }
  if (confirm("Are you sure you want to add those users ?")){
    this.submit()
  }
});